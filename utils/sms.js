const twilio = require("twilio");

const client = twilio(
  process.env.TWILIO_ACCOUNT_SID,
  process.env.TWILIO_AUTH_TOKEN
);

// Option A: Send raw SMS with the OTP code (simple, uses your Twilio number)
const sendOtpSms = async (toPhone, otp) => {
  await client.messages.create({
    body: `Your verification code is ${otp}. It expires in ${process.env.OTP_EXPIRES_MINUTES || 5} minutes.`,
    from: process.env.TWILIO_PHONE_NUMBER,
    to: toPhone,
  });
};

// Option B: Use Twilio Verify service instead (recommended - Twilio manages
// OTP generation/expiry/attempts for you). Swap this in for sendOtpSms +
// skip your own Otp model if you want to fully delegate to Twilio Verify.
const sendVerifyOtp = async (toPhone) => {
  return client.verify.v2
    .services(process.env.TWILIO_VERIFY_SERVICE_SID)
    .verifications.create({ to: toPhone, channel: "sms" });
};

const checkVerifyOtp = async (toPhone, code) => {
  return client.verify.v2
    .services(process.env.TWILIO_VERIFY_SERVICE_SID)
    .verificationChecks.create({ to: toPhone, code });
};

module.exports = { sendOtpSms, sendVerifyOtp, checkVerifyOtp };
