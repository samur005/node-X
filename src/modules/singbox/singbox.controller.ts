import { Body, Controller, Get, Post, UseFilters, UseGuards } from '@nestjs/common';

import { HttpExceptionFilter } from '@common/exception';
import { JwtDefaultGuard } from '@common/guards/jwt-guards';
import { SINGBOX_CONTROLLER, SINGBOX_ROUTES } from '@libs/contracts/api';
import { SyncSingboxCommand } from '@libs/contracts/commands';

import { SingboxService } from './singbox.service';

@UseFilters(HttpExceptionFilter)
@UseGuards(JwtDefaultGuard)
@Controller(SINGBOX_CONTROLLER)
export class SingboxController {
    constructor(private readonly singboxService: SingboxService) {}

    @Post(SINGBOX_ROUTES.SYNC)
    public async sync(@Body() body: SyncSingboxCommand.Request) {
        const response = await this.singboxService.sync(body);
        return { response };
    }

    @Get(SINGBOX_ROUTES.STATUS)
    public async status() {
        const response = await this.singboxService.status();
        return { response };
    }

    @Get(SINGBOX_ROUTES.TRAFFIC)
    public async traffic() {
        const response = await this.singboxService.traffic();
        return { response };
    }
}
