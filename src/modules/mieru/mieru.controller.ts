import { Body, Controller, Get, Post, UseFilters, UseGuards } from '@nestjs/common';

import { HttpExceptionFilter } from '@common/exception';
import { JwtDefaultGuard } from '@common/guards/jwt-guards';
import { MIERU_CONTROLLER, MIERU_ROUTES } from '@libs/contracts/api';
import { SyncMieruCommand } from '@libs/contracts/commands';

import { MieruService } from './mieru.service';

@UseFilters(HttpExceptionFilter)
@UseGuards(JwtDefaultGuard)
@Controller(MIERU_CONTROLLER)
export class MieruController {
    constructor(private readonly mieruService: MieruService) {}

    @Post(MIERU_ROUTES.SYNC)
    public async sync(@Body() body: SyncMieruCommand.Request) {
        const response = await this.mieruService.sync(body);
        return { response };
    }

    @Get(MIERU_ROUTES.STATUS)
    public async status() {
        const response = await this.mieruService.status();
        return { response };
    }

    @Get(MIERU_ROUTES.TRAFFIC)
    public async traffic() {
        const response = await this.mieruService.traffic();
        return { response };
    }
}
