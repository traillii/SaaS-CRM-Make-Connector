import { hashPassword, createSessionCookie } from "./_crypto.js";

export async function onRequestPost({ request, env }) {
  try {
    const { Email, password } = await request.json();

    if (!Email || !Email.includes("@")) {
      return Response.json(
        { error: "Please provide a valid business email address." },
        { status: 400 }
      );
    }
    if (!password || password.length < 8) {
      return Response.json(
        { error: "Password must be at least 8 characters in length." },
        { status: 400 }
      );
    }

    const cleanEmail = Email.toLowerCase().trim();
    const existing = await env.DB.prepare("SELECT id FROM Users WHERE Email = ?")
      .bind(cleanEmail)
      .first();

    if (existing) {
      return Response.json(
        { error: "An account with this email address already exists. Please sign in instead." },
        { status: 409 }
      );
    }

    const { hashHex, saltHex } = await hashPassword(password);

    const result = await env.DB.prepare(
      "INSERT INTO Users (Email, password_hash, salt) VALUES (?, ?, ?)"
    )
      .bind(cleanEmail, hashHex, saltHex)
      .run();

    const cookie = await createSessionCookie(
      result.meta.last_row_id,
      cleanEmail,
      env.JWT_SECRET
    );

    return new Response(
      JSON.stringify({ success: true, Email: cleanEmail }),
      {
        status: 201,
        headers: {
          "Content-Type": "application/json",
          "Set-Cookie": cookie,
        },
      }
    );
  } catch (err) {
    return Response.json(
      { error: "Account registration failed: " + err.message },
      { status: 500 }
    );
  }
}
```[cite: 3]

---

### 2. `functions/api/login.js`

```javascript
import { hashPassword, createSessionCookie } from "./_crypto.js";

export async function onRequestPost({ request, env }) {
  try {
    const { Email, password } = await request.json();

    if (!Email || !password) {
      return Response.json(
        { error: "Please enter both your email address and password." },
        { status: 400 }
      );
    }

    const cleanEmail = Email.toLowerCase().trim();
    const user = await env.DB.prepare(
      "SELECT id, Email, password_hash, salt FROM Users WHERE Email = ?"
    )
      .bind(cleanEmail)
      .first();

    if (!user) {
      return Response.json(
        { error: "Invalid email address or password." },
        { status: 401 }
      );
    }

    const { hashHex } = await hashPassword(password, user.salt);
    if (hashHex !== user.password_hash) {
      return Response.json(
        { error: "Invalid email address or password." },
        { status: 401 }
      );
    }

    const cookie = await createSessionCookie(user.id, user.Email, env.JWT_SECRET);

    return new Response(
      JSON.stringify({ success: true, Email: user.Email }),
      {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Set-Cookie": cookie,
        },
      }
    );
  } catch (err) {
    return Response.json(
      { error: "Sign-in failed: " + err.message },
      { status: 500 }
    );
  }
}
```[cite: 4]

---

### 3. `functions/api/_crypto.js`

```javascript
export async function hashPassword(password, saltHex = null) {
  const encoder = new TextEncoder();
  const salt = saltHex
    ? new Uint8Array(saltHex.match(/.{1,2}/g).map((b) => parseInt(b, 16)))
    : crypto.getRandomValues(new Uint8Array(16));

  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );

  const derivedBits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
    keyMaterial,
    256
  );

  const hashHex = Array.from(new Uint8Array(derivedBits))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const finalSaltHex = Array.from(salt)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  return { hashHex, saltHex: finalSaltHex };
}

export async function createSessionCookie(userId, email, secret = "nordic-crm-secret-key") {
  const encoder = new TextEncoder();
  const payload = JSON.stringify({ userId, email, exp: Date.now() + 7 * 24 * 3600 * 1000 });
  const payloadB64 = btoa(payload);

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(payloadB64));
  const sigHex = Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, "0")).join("");

  return `nordic_session=${payloadB64}.${sigHex}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`;
}
```[cite: 5]
