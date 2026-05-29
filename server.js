import express from "express";
import https from "https";
import fs from "fs";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import bcrypt from "bcrypt";
import { Pool } from "pg";
import dotenv from "dotenv";

dotenv.config();

const app = express();

app.use(express.json());
app.use(helmet());

// Controls repeated login attempts
const loginAttemptLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: {
    error: "Too many failed login attempts. Please try again later.",
  },
});

app.use("/login", loginAttemptLimiter);

// PostgreSQL connection using least-privilege application account
const database = new Pool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 5432),
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  ssl: {
    rejectUnauthorized: true,
    ca: fs.readFileSync("./certs/db-ca-cert.pem", "utf8"),
  },
});

function isValidEmail(email) {
  return typeof email === "string" && email.includes("@") && email.length <= 150;
}

app.post("/login", async (req, res) => {
  const { email, password } = req.body;

  if (!isValidEmail(email) || typeof password !== "string") {
    return res.status(400).json({
      message: "Invalid login request.",
    });
  }

  try {
    const userQuery = `
      SELECT id, email, password_hash
      FROM users
      WHERE email = $1
      LIMIT 1
    `;

    // Parameterized query prevents SQL injection
    const userResult = await database.query(userQuery, [email]);

    if (userResult.rowCount !== 1) {
      return res.status(401).json({
        message: "Invalid email or password.",
      });
    }

    const user = userResult.rows[0];
    
    const isPasswordCorrect = await bcrypt.compare(
      password,
      user.password_hash
    );

    if (!isPasswordCorrect) {
      return res.status(401).json({
        message: "Invalid email or password.",
      });
    }

    return res.status(200).json({
      message: "User authenticated successfully.",
      userId: user.id,
    });
  } catch (err) {
    console.error("Authentication failure:", err);

    return res.status(500).json({
      message: "Unable to process login at this time.",
    });
  }
});

const tlsSettings = {
  key: fs.readFileSync("./certs/server-key.pem"),
  cert: fs.readFileSync("./certs/server-cert.pem"),
};

https.createServer(tlsSettings, app).listen(443, () => {
  console.log("HTTPS server is listening on port 443.");
});
