import { Body, Controller, Get, HttpCode, HttpException, HttpStatus, Post, Req, Res } from '@nestjs/common';
import { Request, Response } from 'express';
import { AuthService } from './auth.service';
import { SignInDto, SignUpDto } from './dto';

@Controller('auth')
export class AuthController {
  constructor(private readonly auth: AuthService) {}

  @Post('signup')
  async signup(@Body() dto: SignUpDto, @Res({ passthrough: true }) res: Response) {
    if (dto.password !== dto.confirmPassword) {
      throw new HttpException({ success: false, message: 'Passwords do not match' }, HttpStatus.BAD_REQUEST);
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
    } catch (e) {
      if (e instanceof Error && e.message === 'EMAIL_EXISTS') {
        throw new HttpException({ success: false, message: 'An account with this email already exists' }, HttpStatus.CONFLICT);
      }
      if (e instanceof Error && e.message === 'AUTH_JWT_SECRET_MISSING') {
        throw new HttpException({ success: false, message: 'Server is missing AUTH_JWT_SECRET' }, HttpStatus.INTERNAL_SERVER_ERROR);
      }
      throw new HttpException({ success: false, message: 'Unexpected error' }, HttpStatus.INTERNAL_SERVER_ERROR);
    }
  }

  @Post('signin')
  @HttpCode(200)
  async signin(@Body() dto: SignInDto, @Res({ passthrough: true }) res: Response) {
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
    } catch (e) {
      if (e instanceof Error && e.message === 'INVALID_CREDENTIALS') {
        throw new HttpException({ success: false, message: 'Invalid email or password' }, HttpStatus.UNAUTHORIZED);
      }
      if (e instanceof Error && e.message === 'AUTH_JWT_SECRET_MISSING') {
        throw new HttpException({ success: false, message: 'Server is missing AUTH_JWT_SECRET' }, HttpStatus.INTERNAL_SERVER_ERROR);
      }
      throw new HttpException({ success: false, message: 'Unexpected error' }, HttpStatus.INTERNAL_SERVER_ERROR);
    }
  }

  @Get('session')
  async session(@Req() req: Request) {
    const token = req.cookies?.nexusai_session as string | undefined;
    const user = this.auth.getUserFromToken(token);
    return { authenticated: Boolean(user), user };
  }

  @Post('signout')
  @HttpCode(200)
  async signout(@Res({ passthrough: true }) res: Response) {
    res.cookie('nexusai_session', '', {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      expires: new Date(0),
      path: '/',
    });
    return { success: true, message: 'Signed out successfully' };
  }
}

