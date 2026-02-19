const express = require("express");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const cors = require("cors");

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(cors());

// 🔐 Demo secrets
const ACCESS_SECRET = "access123";
const REFRESH_SECRET = "refresh123";

// 🗂️ Fake DB for refresh tokens
let refreshTokens = [];

/* ================= LOGIN ================= */
app.post("/login", (req, res) => {
  // Demo user (normally DB se aata)
  const user = { id: 1, username: "Prashant" };

  // Access token (short life)
  const accessToken = jwt.sign(user, ACCESS_SECRET, { expiresIn: "15m" });

  // Refresh token (long life)
  const refreshToken = jwt.sign(user, REFRESH_SECRET, { expiresIn: "7d" });

  // Save refresh token
  refreshTokens.push(refreshToken);

  // Store refresh token in cookie
  res.cookie("refreshToken", refreshToken, { httpOnly: true });

  // Send access token in response
  res.json({ accessToken });
});

/* ============== AUTH MIDDLEWARE ============== */
function authenticateToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) return res.sendStatus(401);

  jwt.verify(token, ACCESS_SECRET, (err, user) => {
    if (err) return res.sendStatus(403);
    req.user = user;
    next();
  });
}

/* ============== PROTECTED ROUTE ============== */
app.get("/profile", authenticateToken, (req, res) => {
  res.json({
    message: "Protected data accessed successfully 🎉",
    user: req.user,
  });
});

/* ============== REFRESH TOKEN ============== */
app.post("/refresh", (req, res) => {
  const refreshToken = req.cookies.refreshToken;

  if (!refreshToken) return res.sendStatus(401);
  if (!refreshTokens.includes(refreshToken)) return res.sendStatus(403);

  jwt.verify(refreshToken, REFRESH_SECRET, (err, user) => {
    if (err) return res.sendStatus(403);

    const newAccessToken = jwt.sign(
      { id: user.id, username: user.username },
      ACCESS_SECRET,
      { expiresIn: "15m" }
    );

    res.json({ accessToken: newAccessToken });
  });
});

/* ============== LOGOUT ============== */
app.post("/logout", (req, res) => {
  const refreshToken = req.cookies.refreshToken;

  refreshTokens = refreshTokens.filter((t) => t !== refreshToken);

  res.clearCookie("refreshToken");
  res.json({ message: "Logged out successfully ✅" });
});

/* ============== SERVER START ============== */
app.listen(5000, () => {
  console.log(" Server running at http://localhost:5000");
});
