const express = require("express");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const { body } = require("express-validator");

const User = require("../models/User");
const Otp = require("../models/Otp");
const { validate } = require("../middleware/validate");
const { otpRequestLimiter, loginLimiter } = require("../middleware/rateLimiter");
const { generateOtp, hashOtp, compareOtp } = require("../utils/otp");
const { sendOtpEmail } = require("../utils/email");
const { sendOtpSms } = require("../utils/sms");
const {
  signAccessToken,
  signRefreshToken,
  verifyRefreshToken,
} = require("../utils/jwt");

const router = express.Router();

// A biometric token is a long-lived token NOT stored in user.refreshTokens,
// so it survives a normal logout (which only revokes session refresh tokens).
const signBiometricToken = (userId) =>
  require("jsonwebtoken").sign(
    { sub: userId, type: "biometric" },
    process.env.JWT_REFRESH_SECRET,
    { expiresIn: "180d" }
  );
/* ------------------------------------------------------------------ */
/*  Helpers                                                            */
/* ------------------------------------------------------------------ */

const issueTokens = async (user) => {
  const accessToken = signAccessToken(user._id.toString());
  const refreshToken = signRefreshToken(user._id.toString());

  const refreshHash = crypto.createHash("sha256").update(refreshToken).digest("hex");
  user.refreshTokens.push(refreshHash);
  // keep only the last 5 sessions
  if (user.refreshTokens.length > 5) user.refreshTokens = user.refreshTokens.slice(-5);
  await user.save();

  return { accessToken, refreshToken };
};

const createAndSendOtp = async ({ identifier, channel, purpose }) => {
  const existing = await Otp.findOne({ identifier, purpose }).sort({ createdAt: -1 });
  if (existing) {
    const secondsSinceLastSend = (Date.now() - existing.lastSentAt.getTime()) / 1000;
    if (secondsSinceLastSend < OTP_RESEND_COOLDOWN_SECONDS) {
      const wait = Math.ceil(OTP_RESEND_COOLDOWN_SECONDS - secondsSinceLastSend);
      const err = new Error(`Please wait ${wait}s before requesting another code`);
      err.status = 429;
      throw err;
    }
  }

  const OTP_EXPIRES_MINUTES = parseInt(process.env.OTP_EXPIRES_MINUTES || "5", 10);

  const otp = generateOtp();
  const codeHash = await hashOtp(otp);
  const expiresAt = new Date(Date.now() + OTP_EXPIRES_MINUTES * 60 * 1000);

  await Otp.findOneAndDelete({ identifier, purpose }); // invalidate previous codes
  await Otp.create({
    identifier,
    channel,
    purpose,
    codeHash,
    expiresAt,
    lastSentAt: new Date(),
  });

  if (channel === "email") {
    await sendOtpEmail(identifier, otp, purpose);
  } else {
    await sendOtpSms(identifier, otp);
  }
};

/* ------------------------------------------------------------------ */
/*  POST /api/auth/register                                            */
/*  Creates an unverified user + sends OTP to email                    */
/* ------------------------------------------------------------------ */
router.post(
  "/register",
  [
    body("fullName").trim().notEmpty().withMessage("Full name is required"),
    body("email").isEmail().withMessage("Valid email required").normalizeEmail(),
    body("phone").trim().isLength({ min: 7 }).withMessage("Valid phone required"),
    body("password").isLength({ min: 8 }).withMessage("Password must be at least 8 characters"),
    body("confirmPassword").custom((value, { req }) => value === req.body.password)
      .withMessage("Passwords do not match"),
  ],
  validate,
  async (req, res) => {
    try {
      const { fullName, email, phone, password } = req.body;

      const existing = await User.findOne({ $or: [{ email }, { phone }] });
      if (existing) {
        return res.status(409).json({ message: "Email or phone already registered" });
      }

      const passwordHash = await bcrypt.hash(password, 12);
      const user = await User.create({ fullName, email, phone, passwordHash });

      await createAndSendOtp({ identifier: email, channel: "email", purpose: "register" });

      res.status(201).json({
        message: "Registration successful. Verification code sent to email.",
        userId: user._id,
        email: user.email,
      });
    } catch (err) {
      res.status(err.status || 500).json({ message: err.message || "Registration failed" });
    }
  }
);

/* ------------------------------------------------------------------ */
/*  POST /api/auth/otp/send                                            */
/*  Body: { identifier, channel: 'email'|'sms', purpose }              */
/* ------------------------------------------------------------------ */
router.post(
  "/otp/send",
  otpRequestLimiter,
  [
    body("identifier").notEmpty(),
    body("channel").isIn(["email", "sms"]),
    body("purpose").isIn(["register", "login", "reset_password"]),
  ],
  validate,
  async (req, res) => {
    try {
      const { identifier, channel, purpose } = req.body;
      await createAndSendOtp({ identifier, channel, purpose });
      res.json({ message: `OTP sent via ${channel}`, expiresInMinutes: OTP_EXPIRES_MINUTES });
    } catch (err) {
      res.status(err.status || 500).json({ message: err.message || "Failed to send OTP" });
    }
  }
);

/* ------------------------------------------------------------------ */
/*  POST /api/auth/otp/verify                                          */
/*  Body: { identifier, purpose, code }                                */
/* ------------------------------------------------------------------ */
router.post(
  "/otp/verify",
  [
    body("identifier").notEmpty(),
    body("purpose").isIn(["register", "login", "reset_password"]),
    body("code").isLength({ min: 4, max: 8 }),
  ],
  validate,
  async (req, res) => {
    try {
      const { identifier, purpose, code } = req.body;

      const record = await Otp.findOne({ identifier, purpose, consumed: false }).sort({
        createdAt: -1,
      });

      if (!record) {
        return res.status(400).json({ message: "No active OTP found. Please request a new one." });
      }

      if (record.expiresAt < new Date()) {
        return res.status(400).json({ message: "OTP expired. Please request a new one." });
      }

      if (record.attempts >= record.maxAttempts) {
        return res.status(429).json({ message: "Too many incorrect attempts. Request a new code." });
      }

      const isMatch = await compareOtp(code, record.codeHash);
      if (!isMatch) {
        record.attempts += 1;
        await record.save();
        return res.status(400).json({
          message: "Incorrect code",
          attemptsLeft: record.maxAttempts - record.attempts,
        });
      }

      record.consumed = true;
      await record.save();

      // Mark user verified depending on purpose/channel
      if (purpose === "register") {
        const user = await User.findOne({
          $or: [{ email: identifier }, { phone: identifier }],
        });
        if (user) {
          if (record.channel === "email") user.isEmailVerified = true;
          if (record.channel === "sms") user.isPhoneVerified = true;
          await user.save();

          const tokens = await issueTokens(user);
          return res.json({
            message: "Verification successful",
            ...tokens,
            user: user.toSafeJSON(),
          });
        }
      }

      // For login / reset_password, just confirm verification here;
      // login flow finalizes tokens in /login, reset flow proceeds to /reset-password
      res.json({ message: "OTP verified successfully", verified: true });
    } catch (err) {
      res.status(500).json({ message: "OTP verification failed" });
    }
  }
);

/* ------------------------------------------------------------------ */
/*  POST /api/auth/login                                               */
/*  Body: { identifier (email or phone), password }                    */
/* ------------------------------------------------------------------ */
router.post(
  "/login",
  loginLimiter,
  [body("identifier").notEmpty(), body("password").notEmpty()],
  validate,
  async (req, res) => {
    try {
      const { identifier, password } = req.body;

      const user = await User.findOne({
        $or: [{ email: identifier.toLowerCase() }, { phone: identifier }],
      });

      if (!user || !(await user.comparePassword(password))) {
        return res.status(401).json({ message: "Invalid credentials" });
      }

      if (!user.isEmailVerified) {
        return res.status(403).json({
          message: "Email not verified",
          requiresOtp: true,
          identifier: user.email,
        });
      }

user.lastLoginAt = new Date();
      const tokens = await issueTokens(user);
      const biometricToken = signBiometricToken(user._id.toString());

      res.json({
        message: "Login successful",
        ...tokens,
        biometricToken,
        user: user.toSafeJSON(),
      });
    } catch (err) {
      res.status(500).json({ message: "Login failed" });
    }
  }
);
/* ------------------------------------------------------------------ */
/*  POST /api/auth/refresh                                             */
/* ------------------------------------------------------------------ */
router.post("/refresh", async (req, res) => {
  try {
    const { refreshToken } = req.body;
    if (!refreshToken) return res.status(401).json({ message: "Refresh token required" });

    const decoded = verifyRefreshToken(refreshToken);
    const user = await User.findById(decoded.sub);
    if (!user) return res.status(401).json({ message: "Invalid refresh token" });

    const hash = crypto.createHash("sha256").update(refreshToken).digest("hex");
    if (!user.refreshTokens.includes(hash)) {
      return res.status(401).json({ message: "Refresh token revoked" });
    }

    // rotate refresh token
    user.refreshTokens = user.refreshTokens.filter((t) => t !== hash);
    const tokens = await issueTokens(user);

    res.json(tokens);
  } catch (err) {
    res.status(401).json({ message: "Invalid or expired refresh token" });
  }
});

/* ------------------------------------------------------------------ */
/*  POST /api/auth/logout                                              */
/* ------------------------------------------------------------------ */
router.post("/logout", async (req, res) => {
  try {
    const { refreshToken } = req.body;
    if (refreshToken) {
      const decoded = verifyRefreshToken(refreshToken);
      const user = await User.findById(decoded.sub);
      if (user) {
        const hash = crypto.createHash("sha256").update(refreshToken).digest("hex");
        user.refreshTokens = user.refreshTokens.filter((t) => t !== hash);
        await user.save();
      }
    }
    res.json({ message: "Logged out" });
  } catch (err) {
    res.json({ message: "Logged out" });
  }
});

/* ------------------------------------------------------------------ */
/*  POST /api/auth/forgot-password                                     */
/*  Sends OTP for password reset                                       */
/* ------------------------------------------------------------------ */
router.post(
  "/forgot-password",
  otpRequestLimiter,
  [body("email").isEmail().normalizeEmail()],
  validate,
  async (req, res) => {
    try {
      const { email } = req.body;
      const user = await User.findOne({ email });
      // Respond generically either way to avoid user enumeration
      if (user) {
        await createAndSendOtp({ identifier: email, channel: "email", purpose: "reset_password" });
      }
      res.json({ message: "If that account exists, a reset code has been sent." });
    } catch (err) {
      res.status(500).json({ message: "Failed to process request" });
    }
  }
);

/* ------------------------------------------------------------------ */
/*  POST /api/auth/biometric-login                                     */
/*  Body: { biometricToken } - exchanges a long-lived biometric token  */
/*  for a fresh normal session. Survives regular logout since this     */
/*  token type is never stored in user.refreshTokens.                  */
/* ------------------------------------------------------------------ */
router.post("/biometric-login", async (req, res) => {
  try {
    const { biometricToken } = req.body;
    if (!biometricToken) {
      return res.status(400).json({ message: "Biometric token required" });
    }

    const decoded = require("jsonwebtoken").verify(
      biometricToken,
      process.env.JWT_REFRESH_SECRET
    );

    if (decoded.type !== "biometric") {
      return res.status(401).json({ message: "Invalid token type" });
    }

    const user = await User.findById(decoded.sub);
    if (!user) {
      return res.status(401).json({ message: "User no longer exists" });
    }

    const tokens = await issueTokens(user);
    res.json({ message: "Biometric login successful", ...tokens, user: user.toSafeJSON() });
  } catch (err) {
    res.status(401).json({ message: "Invalid or expired biometric token" });
  }
});

module.exports = router;
