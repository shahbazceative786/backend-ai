"use strict";
var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
var __metadata = (this && this.__metadata) || function (k, v) {
    if (typeof Reflect === "object" && typeof Reflect.metadata === "function") return Reflect.metadata(k, v);
};
var __param = (this && this.__param) || function (paramIndex, decorator) {
    return function (target, key) { decorator(target, key, paramIndex); }
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.AuthController = void 0;
const common_1 = require("@nestjs/common");
const auth_service_1 = require("./auth.service");
const dto_1 = require("./dto");
let AuthController = class AuthController {
    constructor(auth) {
        this.auth = auth;
    }
    async signup(dto, res) {
        if (dto.password !== dto.confirmPassword) {
            throw new common_1.HttpException({ success: false, message: 'Passwords do not match' }, common_1.HttpStatus.BAD_REQUEST);
        }
        try {
            const user = await this.auth.signUp({ fullName: dto.fullName, email: dto.email, password: dto.password });
            const { token, maxAgeSeconds } = this.auth.issueSessionToken(user.id, dto.rememberMe);
            res.cookie('nexusai_session', token, {
                httpOnly: true,
                secure: process.env.NODE_ENV === 'production',
                sameSite: 'lax',
                maxAge: maxAgeSeconds * 1000,
                path: '/',
            });
            return { success: true, message: 'Account created successfully', user };
        }
        catch (e) {
            if (e instanceof Error && e.message === 'EMAIL_EXISTS') {
                throw new common_1.HttpException({ success: false, message: 'An account with this email already exists' }, common_1.HttpStatus.CONFLICT);
            }
            if (e instanceof Error && e.message === 'AUTH_JWT_SECRET_MISSING') {
                throw new common_1.HttpException({ success: false, message: 'Server is missing AUTH_JWT_SECRET' }, common_1.HttpStatus.INTERNAL_SERVER_ERROR);
            }
            throw new common_1.HttpException({ success: false, message: 'Unexpected error' }, common_1.HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }
    async signin(dto, res) {
        try {
            const user = await this.auth.signIn({ email: dto.email, password: dto.password });
            const { token, maxAgeSeconds } = this.auth.issueSessionToken(user.id, dto.rememberMe);
            res.cookie('nexusai_session', token, {
                httpOnly: true,
                secure: process.env.NODE_ENV === 'production',
                sameSite: 'lax',
                maxAge: maxAgeSeconds * 1000,
                path: '/',
            });
            return { success: true, message: 'Signed in successfully', user };
        }
        catch (e) {
            if (e instanceof Error && e.message === 'INVALID_CREDENTIALS') {
                throw new common_1.HttpException({ success: false, message: 'Invalid email or password' }, common_1.HttpStatus.UNAUTHORIZED);
            }
            if (e instanceof Error && e.message === 'AUTH_JWT_SECRET_MISSING') {
                throw new common_1.HttpException({ success: false, message: 'Server is missing AUTH_JWT_SECRET' }, common_1.HttpStatus.INTERNAL_SERVER_ERROR);
            }
            throw new common_1.HttpException({ success: false, message: 'Unexpected error' }, common_1.HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }
    async session(req) {
        const token = req.cookies?.nexusai_session;
        const user = this.auth.getUserFromToken(token);
        return { authenticated: Boolean(user), user };
    }
    async signout(res) {
        res.cookie('nexusai_session', '', {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'lax',
            expires: new Date(0),
            path: '/',
        });
        return { success: true, message: 'Signed out successfully' };
    }
};
exports.AuthController = AuthController;
__decorate([
    (0, common_1.Post)('signup'),
    __param(0, (0, common_1.Body)()),
    __param(1, (0, common_1.Res)({ passthrough: true })),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [dto_1.SignUpDto, Object]),
    __metadata("design:returntype", Promise)
], AuthController.prototype, "signup", null);
__decorate([
    (0, common_1.Post)('signin'),
    (0, common_1.HttpCode)(200),
    __param(0, (0, common_1.Body)()),
    __param(1, (0, common_1.Res)({ passthrough: true })),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [dto_1.SignInDto, Object]),
    __metadata("design:returntype", Promise)
], AuthController.prototype, "signin", null);
__decorate([
    (0, common_1.Get)('session'),
    __param(0, (0, common_1.Req)()),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [Object]),
    __metadata("design:returntype", Promise)
], AuthController.prototype, "session", null);
__decorate([
    (0, common_1.Post)('signout'),
    (0, common_1.HttpCode)(200),
    __param(0, (0, common_1.Res)({ passthrough: true })),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [Object]),
    __metadata("design:returntype", Promise)
], AuthController.prototype, "signout", null);
exports.AuthController = AuthController = __decorate([
    (0, common_1.Controller)('auth'),
    __metadata("design:paramtypes", [auth_service_1.AuthService])
], AuthController);
//# sourceMappingURL=auth.controller.js.map