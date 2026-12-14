import { Body, Controller, Get, Post, UseFilters, UseGuards } from '@nestjs/common';

import { HttpExceptionFilter } from '@common/exception';
import { JwtDefaultGuard } from '@common/guards/jwt-guards';
import { OLCRTC_CONTROLLER, OLCRTC_ROUTES } from '@libs/contracts/api';
import { GenerateOlcrtcRoomCommand, SyncOlcrtcCommand } from '@libs/contracts/commands';

import { OlcrtcService } from './olcrtc.service';

@UseFilters(HttpExceptionFilter)
@UseGuards(JwtDefaultGuard)
@Controller(OLCRTC_CONTROLLER)
export class OlcrtcController {
    constructor(private readonly olcrtcService: OlcrtcService) {}

    @Post(OLCRTC_ROUTES.SYNC)
    public async sync(@Body() body: SyncOlcrtcCommand.Request) {
        const response = await this.olcrtcService.sync(body);
        return { response };
    }

    @Post(OLCRTC_ROUTES.GENERATE_ROOM)
    public async generateRoom(@Body() body: GenerateOlcrtcRoomCommand.Request) {
        const response = await this.olcrtcService.generateRoom(body);
        return { response };
    }

    @Get(OLCRTC_ROUTES.TRAFFIC)
    public async traffic() {
        const response = await this.olcrtcService.traffic();
        return { response };
    }

    @Get(OLCRTC_ROUTES.STATUS)
    public async status() {
        const response = await this.olcrtcService.status();
        return { response };
    }
}
