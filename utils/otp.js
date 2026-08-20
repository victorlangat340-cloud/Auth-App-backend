const crypto = require("crypto");
const bcrypt = require("bcryptjs");

const OTP_LENGTH = parseInt(process.env.OTP_LENGTH || "6", 10);

// Cryptographically secure numeric OTP generator
const generateOtp = () => {
  const digits = "0123456789";
  let otp = "";
  const bytes = crypto.randomBytes(OTP_LENGTH);
  for (let i = 0; i < OTP_LENGTH; i++) {
    otp += digits[bytes[i] % 10];
  }
  return otp;
};

const hashOtp = async (otp) => bcrypt.hash(otp, 10);
const compareOtp = async (otp, hash) => bcrypt.compare(otp, hash);

module.exports = { generateOtp, hashOtp, compareOtp };
