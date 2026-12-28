process.title = 'rw-node';
import 'zod/compile';
import * as bodyParser from '@kastov/body-parser-with-zstd';
import compression from 'compression';
import express, { json } from 'express';
import helmet from 'helmet';
import { Server } from 'https';
import morgan from 'morgan';
import { utilities as nestWinstonModuleUtilities, WinstonModule } from 'nest-winston';
import { ZodValidationPipe } from 'nestjs-zod';
import { createSecureContext, SecureContext, SecureVersion } from 'node:tls';
import { createLogger } from 'winston';
import * as winston from 'winston';

import { HttpsOptions } from '@nestjs/common/interfaces/external/https-options.interface';
import { NestFactory } from '@nestjs/core';

import { TypedConfigService } from '@common/config/app-config/typed-config.service';
import { NotFoundExceptionFilter } from '@common/exception';
import { acquireInstanceLock } from '@common/utils/acquire-instance-lock';
import { parseNodePayload } from '@common/utils/decode-node-payload';
import { makeSniVerifier } from '@common/utils/decode-node-payload/decode-servername.util';
import { customLogFilter } from '@common/utils/filter-logs';
import { getDuplicateInstanceMessage } from '@common/utils/get-duplicate-instance-message';
import { getStartMessage } from '@common/utils/get-start-message';
import { isDevelopment } from '@common/utils/is-development';
import { ROOT } from '@libs/contracts/api';
import {
    XRAY_INTERNAL_FULL_PATH,
    XRAY_INTERNAL_FULL_WEBHOOK_PATH,
} from '@libs/contracts/constants';

import { AppModule } from './app.module';
import {plainBootDisposition,freshManagedMarker,freshMixedManagedMarker} from '@common/management/plain-private-operation';
import {PlainPrivateModule} from '@common/management/plain-private.module';
import {MixedPrivateModule} from '@common/management/mixed-private.module';
import {digest} from '@common/management/plain-vless-recovery';
import {targetMutationAdmission} from '@common/management/target-mutation-admission';

const logger = createLogger({
    transports: [new winston.transports.Console()],
    format: winston.format.combine(
        customLogFilter(),
        winston.format.timestamp({
            format: 'YYYY-MM-DD HH:mm:ss.SSS',
        }),
        winston.format.align(),
        // winston.format.ms(),
        nestWinstonModuleUtilities.format.nestLike('', {
            colors: true,
            prettyPrint: true,
            processId: false,
            appName: false,
        }),
    ),
    level: isDevelopment() ? 'debug' : 'info',
});

async function bootstrap(): Promise<void> {
    const internalSocketPath = process.env.INTERNAL_SOCKET_PATH!;
    const sniVerification = process.env.SNI_VERIFICATION === 'true';

    const nodePayload = parseNodePayload(logger);

    let tlsCertOptions: HttpsOptions;

    if (sniVerification) {
        const realCtx: SecureContext = createSecureContext({
            key: nodePayload.nodeKeyPem,
            cert: nodePayload.nodeCertPem,
            ca: [nodePayload.caCertPem],
            minVersion: 'TLSv1.3',
        });

        const verifySni = makeSniVerifier(nodePayload.caCertPem, nodePayload.jwtPublicKey);

        tlsCertOptions = {
            SNICallback: (
                servername: string,
                cb: (err: Error | null, ctx?: SecureContext) => void,
            ) => (verifySni(servername) ? cb(null, realCtx) : cb(new Error('unknown sni'))),
        } as HttpsOptions;
    } else {
        tlsCertOptions = {
            key: nodePayload.nodeKeyPem,
            cert: nodePayload.nodeCertPem,
            ca: [nodePayload.caCertPem],
        } satisfies HttpsOptions;
    }

    const httpsOptions: { minVersion?: SecureVersion } & HttpsOptions = {
        ...tlsCertOptions,
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.3',
        handshakeTimeout: 10_000,
    } as { minVersion?: SecureVersion } & HttpsOptions;

    const scope=process.env.RWX_PLAIN_MANAGED_SCOPE;
    const mixedScope=process.env.RWX_MIXED_MANAGED_SCOPE;
    const conflict=scope!==undefined&&mixedScope!==undefined;
    const bootDisposition=await plainBootDisposition(scope);
    const managedMarker=!conflict&&mixedScope===undefined&&bootDisposition==='initial'?await freshManagedMarker(scope):null;
    const mixedMarker=!conflict&&scope===undefined&&mixedScope!==undefined?await freshMixedManagedMarker(mixedScope):null;
    // Refuse to register private routes unless the exact root-installed
    // fresh identity and persistent mount are observable before bootstrap.
    const managedLock=managedMarker||mixedMarker?await acquireInstanceLock(true):false;
    if((managedMarker||mixedMarker)&&!managedLock)throw Error('MANAGED_INSTANCE_LOCK_REFUSED');
    const rootModule=managedMarker?{module:AppModule,imports:[PlainPrivateModule.forManagedBoot(managedMarker)]}:mixedMarker?{module:AppModule,imports:[MixedPrivateModule.forManagedBoot(mixedMarker)]}:AppModule;
    const app = await NestFactory.create(rootModule, {
        httpsOptions,
        bodyParser: false,
        logger: WinstonModule.createLogger({
            instance: logger,
        }),
    });

    app.use(
        bodyParser.json({
            limit: '1000mb',
        }),
    );

    const nodeHttpServer: Server = app.getHttpServer();
    nodeHttpServer.keepAliveTimeout = 60_000;
    nodeHttpServer.headersTimeout = 61_000;

    // app.use(json({ limit: '1000mb' }));

    app.use(compression());

    const config = app.get(TypedConfigService);

    app.use(helmet());

    if (isDevelopment()) {
        app.use(morgan('short'));
    }

    app.useGlobalFilters(new NotFoundExceptionFilter());

    app.setGlobalPrefix(ROOT, {
        exclude: [XRAY_INTERNAL_FULL_PATH, XRAY_INTERNAL_FULL_WEBHOOK_PATH],
    });

    app.useGlobalPipes(new ZodValidationPipe());

    // Old lease cannot survive process restart. Complete ordinary internal
    // bootstrap before installing quarantine, but bind no public listener
    // until the immutable local management seal/state has been checked.
    await app.init();
    if(managedMarker){
        const current=await freshManagedMarker(scope);
        if(!current||digest(current)!==digest(managedMarker))throw Error('MANAGED_BOOT_IDENTITY_CHANGED');
        targetMutationAdmission.reserveManagedBoot(managedMarker.operationId);
    }else if(mixedMarker){
        const current=await freshMixedManagedMarker(mixedScope);
        if(!current||digest(current)!==digest(mixedMarker))throw Error('MANAGED_BOOT_IDENTITY_CHANGED');
        targetMutationAdmission.reserveManagedBoot(mixedMarker.operationId);
    }else if(conflict||mixedScope!==undefined||bootDisposition!=='ordinary'||await plainBootDisposition(scope)!=='ordinary')targetMutationAdmission.quarantineBoot();
    await app.listen(config.getOrThrow('NODE_PORT'));

    const httpAdapter = app.getHttpAdapter();
    const httpServer = httpAdapter.getInstance();

    const internalApp = express();
    internalApp.use(json({ limit: '1000mb' }));

    // '/' + REST_API.VISION.BLOCK_IP, '/' + REST_API.VISION.UNBLOCK_IP
    internalApp.use(
        [XRAY_INTERNAL_FULL_PATH, XRAY_INTERNAL_FULL_WEBHOOK_PATH],
        (req, res, next) => {
            req.url = req.originalUrl;

            httpServer.handle(req, res, next);
        },
    );

    const internalServer = internalApp.listen('\0' + internalSocketPath);

    let internalServerClosed = false;

    const closeInternalServer = () => {
        if (internalServerClosed) return;
        internalServerClosed = true;

        internalServer.close(() => {
            logger.info('Shutting down...');
        });
    };

    app.enableShutdownHooks();

    process.on('SIGINT', closeInternalServer);
    process.on('SIGTERM', closeInternalServer);

    logger.info('\n' + (await getStartMessage(config.getOrThrow('NODE_PORT'), app)) + '\n');

    const instanceLockAcquired = managedLock || await acquireInstanceLock();

    if (!instanceLockAcquired && !config.getOrThrow('SUPPRESS_DUPLICATE_INSTANCE_WARNING')) {
        logger.error('\n' + getDuplicateInstanceMessage() + '\n');
    }

    if (import.meta.webpackHot) {
        import.meta.webpackHot.accept();
        import.meta.webpackHot.dispose(() => app.close());
    }
}

void bootstrap().catch((e) => {
    logger.error(e instanceof Error ? e.message : String(e));
    process.exit(1);
});
