const express = require("express");
const { body } = require("express-validator");
const { protect } = require("../middleware/auth");
const { validate } = require("../middleware/validate");
const User = require("../models/User");

const router = express.Router();

// GET /api/user/biometric-token - mint a long-lived biometric token for
// the currently logged-in user, so they can enroll biometric login
// without needing to store the regular (revocable) session refresh token.
router.get("/biometric-token", protect, async (req, res) => {
  const jwt = require("jsonwebtoken");
  const token = jwt.sign(
    { sub: req.user._id.toString(), type: "biometric" },
    process.env.JWT_REFRESH_SECRET,
    { expiresIn: "180d" }
  );
  res.json({ biometricToken: token });
});

// PATCH /api/user/biometric - enable/disable biometric login flag
// (actual biometric secret/keys are stored securely on-device; this just
// tracks the user's preference so the app can prompt appropriately)
router.patch(
  "/biometric",
  protect,
  [body("enabled").isBoolean()],
  validate,
  async (req, res) => {
    req.user.biometricEnabled = req.body.enabled;
    await req.user.save();
    res.json({ biometricEnabled: req.user.biometricEnabled });
  }
);

// POST /api/user/change-password - while logged in
router.post(
  "/change-password",
  protect,
  [
    body("currentPassword").notEmpty(),
    body("newPassword").isLength({ min: 8 }),
  ],
  validate,
  async (req, res) => {
    const bcrypt = require("bcryptjs");
    const { currentPassword, newPassword } = req.body;

    const isMatch = await req.user.comparePassword(currentPassword);
    if (!isMatch) {
      return res.status(400).json({ message: "Current password is incorrect" });
    }

    req.user.passwordHash = await bcrypt.hash(newPassword, 12);
    req.user.refreshTokens = [];
    await req.user.save();

    res.json({ message: "Password changed. Please log in again." });
  }
);

module.exports = router;
