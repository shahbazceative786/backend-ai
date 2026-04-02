import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { randomUUID } from 'crypto';
import { PublicUser } from './types';

interface UserRecord extends PublicUser {
  passwordHash: string;
}

interface SessionPayload {
  sub: string; // user id
}

export class AuthService {
  private usersByEmail = new Map<string, UserRecord>();

  async signUp(params: { fullName: string; email: string; password: string }): Promise<PublicUser> {
    const email = params.email.trim().toLowerCase();
    if (this.usersByEmail.has(email)) {
      const error = new Error('EMAIL_EXISTS');
      throw error;
    }

    const passwordHash = await bcrypt.hash(params.password, 10);
    const user: UserRecord = {
      id: randomUUID(),
      fullName: params.fullName.trim(),
      email,
      createdAt: new Date().toISOString(),
      passwordHash,
    };

    this.usersByEmail.set(email, user);
    return this.toPublic(user);
  }

  async signIn(params: { email: string; password: string }): Promise<PublicUser> {
    const email = params.email.trim().toLowerCase();
    const user = this.usersByEmail.get(email);
    if (!user) {
      const error = new Error('INVALID_CREDENTIALS');
      throw error;
    }

    const ok = await bcrypt.compare(params.password, user.passwordHash);
    if (!ok) {
      const error = new Error('INVALID_CREDENTIALS');
      throw error;
    }

    return this.toPublic(user);
  }

  issueSessionToken(userId: string, rememberMe: boolean | undefined): { token: string; maxAgeSeconds: number } {
    const secret = process.env.AUTH_JWT_SECRET;
    if (!secret) {
      throw new Error('AUTH_JWT_SECRET_MISSING');
    }

    const maxAgeSeconds = rememberMe ? 60 * 60 * 24 * 30 : 60 * 60 * 24 * 7;
    const token = jwt.sign({ sub: userId } satisfies SessionPayload, secret, { expiresIn: maxAgeSeconds });
    return { token, maxAgeSeconds };
  }

  getUserFromToken(token: string | undefined): PublicUser | null {
    if (!token) return null;
    const secret = process.env.AUTH_JWT_SECRET;
    if (!secret) return null;

    try {
      const payload = jwt.verify(token, secret) as SessionPayload;
      const user = [...this.usersByEmail.values()].find((u) => u.id === payload.sub);
      return user ? this.toPublic(user) : null;
    } catch {
      return null;
    }
  }

  private toPublic(user: UserRecord): PublicUser {
    return {
      id: user.id,
      fullName: user.fullName,
      email: user.email,
      createdAt: user.createdAt,
    };
  }
}

