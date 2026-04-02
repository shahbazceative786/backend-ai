"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.AuthService = void 0;
const bcryptjs_1 = __importDefault(require("bcryptjs"));
const jsonwebtoken_1 = __importDefault(require("jsonwebtoken"));
const crypto_1 = require("crypto");
class AuthService {
    constructor() {
        this.usersByEmail = new Map();
    }
    async signUp(params) {
        const email = params.email.trim().toLowerCase();
        if (this.usersByEmail.has(email)) {
            const error = new Error('EMAIL_EXISTS');
            throw error;
        }
        const passwordHash = await bcryptjs_1.default.hash(params.password, 10);
        const user = {
            id: (0, crypto_1.randomUUID)(),
            fullName: params.fullName.trim(),
            email,
            createdAt: new Date().toISOString(),
            passwordHash,
        };
        this.usersByEmail.set(email, user);
        return this.toPublic(user);
    }
    async signIn(params) {
        const email = params.email.trim().toLowerCase();
        const user = this.usersByEmail.get(email);
        if (!user) {
            const error = new Error('INVALID_CREDENTIALS');
            throw error;
        }
        const ok = await bcryptjs_1.default.compare(params.password, user.passwordHash);
        if (!ok) {
            const error = new Error('INVALID_CREDENTIALS');
            throw error;
        }
        return this.toPublic(user);
    }
    issueSessionToken(userId, rememberMe) {
        const secret = process.env.AUTH_JWT_SECRET;
        if (!secret) {
            throw new Error('AUTH_JWT_SECRET_MISSING');
        }
        const maxAgeSeconds = rememberMe ? 60 * 60 * 24 * 30 : 60 * 60 * 24 * 7;
        const token = jsonwebtoken_1.default.sign({ sub: userId }, secret, { expiresIn: maxAgeSeconds });
        return { token, maxAgeSeconds };
    }
    getUserFromToken(token) {
        if (!token)
            return null;
        const secret = process.env.AUTH_JWT_SECRET;
        if (!secret)
            return null;
        try {
            const payload = jsonwebtoken_1.default.verify(token, secret);
            const user = [...this.usersByEmail.values()].find((u) => u.id === payload.sub);
            return user ? this.toPublic(user) : null;
        }
        catch {
            return null;
        }
    }
    toPublic(user) {
        return {
            id: user.id,
            fullName: user.fullName,
            email: user.email,
            createdAt: user.createdAt,
        };
    }
}
exports.AuthService = AuthService;
//# sourceMappingURL=auth.service.js.map