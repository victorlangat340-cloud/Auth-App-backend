const nodemailer = require("nodemailer");

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: parseInt(process.env.SMTP_PORT || "587", 10),
  secure: process.env.SMTP_SECURE === "true",
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

const sendOtpEmail = async (toEmail, otp, purpose) => {
  const subjectMap = {
    register: "Verify your email",
    login: "Your login verification code",
    reset_password: "Reset your password",
  };

  await transporter.sendMail({
    from: process.env.SMTP_FROM,
    to: toEmail,
    subject: subjectMap[purpose] || "Your verification code",
    html: `
      <div style="font-family: Arial, sans-serif; max-width: 480px; margin: auto;">
        <h2 style="color:#111">Verification Code</h2>
        <p>Use the code below to continue. It expires in ${process.env.OTP_EXPIRES_MINUTES || 5} minutes.</p>
        <div style="font-size:32px; letter-spacing:8px; font-weight:bold; background:#f5e9ee; color:#c2185b; padding:16px 24px; border-radius:12px; text-align:center;">
          ${otp}
        </div>
        <p style="color:#888; font-size:12px; margin-top:24px;">If you didn't request this, you can safely ignore this email.</p>
      </div>
    `,
  });
};

module.exports = { sendOtpEmail };
