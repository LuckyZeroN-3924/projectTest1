import express from "express";
import rateLimit from "express-rate-limit";
import {
  registerStart,
  registerVerify,
  registerResend,
  login,
  profile,
  logout,
  forgotPassword,
  resetPassword,
  checkEmail,
} from "../controllers/authControllers.js";

const router = express.Router();

// --- Rate limits (tách theo use-case) ---
const keyByIp = (req) => req.ip;
const keyByEmail = (req) => req.body?.email || req.query?.email || req.ip;

// Bỏ qua OPTIONS để preflight không bị đếm
const skipIfSafe = (req) => req.method === "OPTIONS";
const wrap = (limiter) => (req, res, next) =>
  skipIfSafe(req) ? next() : limiter(req, res, next);

const loginLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 8,
  keyGenerator: keyByIp,
  standardHeaders: true,
  legacyHeaders: false,
});

const resendOtpLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 3,
  keyGenerator: keyByEmail, // theo email: tránh NAT IP chung
  standardHeaders: true,
  legacyHeaders: false,
});

const verifyOtpLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 20,
  keyGenerator: keyByEmail,
  standardHeaders: true,
  legacyHeaders: false,
});

// --- Routes ---
// /api/auth/csrf-token đã khai ở server.js (không khai trùng ở đây)

router.post("/register/start", wrap(resendOtpLimiter), registerStart);
router.post("/register/verify-otp", wrap(verifyOtpLimiter), registerVerify);
router.post("/register/resend-otp", wrap(resendOtpLimiter), registerResend);

router.post("/login", wrap(loginLimiter), login);
router.get("/profile", profile);
router.post("/logout", logout);

router.post("/forgot-password", wrap(resendOtpLimiter), forgotPassword);
router.post("/reset-password", resetPassword);

router.post("/check-email", checkEmail);

export default router;
