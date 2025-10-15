import dotenv from "dotenv";
dotenv.config();

import express from "express";
import path from "path";
import { fileURLToPath } from "url";
import fs from "fs";
import cors from "cors";
import cookieParser from "cookie-parser";
import xss from "xss-clean";
import mongoSanitize from "express-mongo-sanitize";
import helmet from "helmet";
import csurf from "csurf";

import authRoute from "./routes/authRouters.js";
import taskRoute from "./routes/tasksRouters.js";
import projectRoute from "./routes/projectsRouters.js";
import pomodoroRoute from "./routes/pomodoroRouters.js";
import eventsRoute from "./routes/eventsRouters.js";
import { connectDB } from "./config/db.js";

const app = express();

// ===== Paths / env =====
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = process.env.PORT || 5001;
const isProd = process.env.NODE_ENV === "production";
const FRONTEND_URL = process.env.FRONTEND_URL || "http://localhost:5173";
const API_URL = process.env.API_URL || `http://localhost:${PORT}`;
const cookieSameSite = isProd ? "none" : "lax";

// QUAN TRỌNG: sau reverse proxy (Render/Cloudflare) để lấy đúng req.ip + set cookie secure
app.set("trust proxy", 1);

// ===== Middlewares (order matters) =====
app.use(express.json());
app.use(xss());
app.use(
  mongoSanitize({
    replaceWith: "_",
  })
);
app.use(cookieParser());

// Helmet + CSP (nên để gọn, chỉ whitelists cần thiết)
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"], // tránh vỡ UI lib
        imgSrc: ["'self'", "data:"],
        connectSrc: ["'self'", FRONTEND_URL, API_URL],
      },
    },
    hsts: isProd
      ? { maxAge: 31536000, includeSubDomains: true, preload: true }
      : false,
  })
);

// CORS cho đúng origin + cookie + headers/methods cần thiết
const corsOptions = {
  origin: FRONTEND_URL,
  credentials: true,
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "X-XSRF-TOKEN", "Authorization"],
};
app.use(cors(corsOptions));
// Đáp ứng preflight sớm để không bị đếm rate-limit/CSRF
app.options("*", cors(corsOptions));

// === CSRF (cookie-based) ===
// Cookie XSRF phải đọc được ở FE => httpOnly:false
const csrfProtection = csurf({
  cookie: {
    httpOnly: false,
    sameSite: cookieSameSite,
    secure: isProd, // cần HTTPS ở production
  },
});

// Cấp token (FE gọi trước khi POST/PUT/DELETE)
app.get("/api/auth/csrf-token", csrfProtection, (req, res) => {
  const token = req.csrfToken();
  res.cookie("XSRF-TOKEN", token, {
    httpOnly: false,
    sameSite: cookieSameSite,
    secure: isProd,
  });
  res.json({ csrfToken: token });
});

// Áp CSRF cho các request đổi trạng thái dưới /api
app.use("/api", (req, res, next) => {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  return csrfProtection(req, res, next);
});

// ===== Routes =====
app.use("/api/auth", authRoute);
app.use("/api/tasks", taskRoute);
app.use("/api/projects", projectRoute);
app.use("/api/pomodoro", pomodoroRoute);
app.use("/api/events", eventsRoute);

// ===== Serve frontend (prod hoặc có dist) =====
const distPath = path.join(__dirname, "../../frontend/dist");
const hasDist = fs.existsSync(distPath);
if (isProd || hasDist) {
  app.use(express.static(distPath));
  app.get("*", (_req, res) => {
    res.sendFile(path.join(distPath, "index.html"));
  });
}

// ===== Error handlers =====
app.use((err, _req, res, next) => {
  if (err && err.code === "EBADCSRFTOKEN") {
    return res.status(403).json({ message: "CSRF token không hợp lệ" });
  }
  return next(err);
});

app.use((err, _req, res, _next) => {
  console.error(err);
  if (!res.headersSent) {
    res
      .status(err.status || 500)
      .json({ message: err.message || "Lỗi server" });
  }
});

// ===== Start =====
connectDB()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`✅ Server đang chạy tại cổng ${PORT}`);
      console.log(`FRONTEND_URL: ${FRONTEND_URL}`);
    });
  })
  .catch((err) => {
    console.error("Kết nối DB thất bại:", err);
    process.exit(1);
  });
