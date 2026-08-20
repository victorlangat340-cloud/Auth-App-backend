const mongoose = require("mongoose");

const OtpSchema = new mongoose.Schema(
  {
    identifier: { type: String, required: true, index: true }, // email or phone
    channel: { type: String, enum: ["email", "sms"], required: true },
    purpose: {
      type: String,
      enum: ["register", "login", "reset_password"],
      required: true,
    },
    codeHash: { type: String, required: true },
    attempts: { type: Number, default: 0 },
    maxAttempts: { type: Number, default: 5 },
    expiresAt: { type: Date, required: true },
    consumed: { type: Boolean, default: false },
    lastSentAt: { type: Date, default: Date.now },
  },
  { timestamps: true }
);

// Auto-delete expired OTP docs (TTL index)
OtpSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model("Otp", OtpSchema);
