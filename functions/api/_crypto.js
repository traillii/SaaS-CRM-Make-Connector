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

export async function verifyPassword(password, storedHashHex, saltHex) {
  if (!password || !storedHashHex || !saltHex) return false;
  const { hashHex } = await hashPassword(password, saltHex);
  if (hashHex.length !== storedHashHex.length) return false;
  let diff = 0;
  for (let i = 0; i < hashHex.length; i++) {
    diff |= hashHex.charCodeAt(i) ^ storedHashHex.charCodeAt(i);
  }
  return diff === 0;
}

export async function createSessionCookie(
  userId,
  email,
  secret = "nordic-crm-secret-key"
) {
  const encoder = new TextEncoder();
  const payload = JSON.stringify({
    userId,
    email,
    exp: Date.now() + 7 * 24 * 3600 * 1000,
  });
  const payloadB64 = btoa(payload);

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(payloadB64));
  const sigHex = Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  return `nordic_session=${payloadB64}.${sigHex}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`;
}
```[cite: 22]

---

### 2. `functions/api/register.js`

```javascript
import { hashPassword, createSessionCookie } from "./_crypto.js";

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function generateUserId() {
  const randomSuffix = crypto.randomUUID().replace(/-/g, "").slice(0, 8);
  return `usr_${Date.now()}${randomSuffix}`;
}

function formatDateISO(date) {
  return date.toISOString().slice(0, 10); // YYYY-MM-DD
}

async function createNotionUser({ notionToken, databaseId, userId, email }) {
  const now = new Date();
  const trialEnd = new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000);
  const createdAtStr = formatDateISO(now);
  const trialStartStr = formatDateISO(now);
  const trialEndStr = formatDateISO(trialEnd);

  const response = await fetch("https://api.notion.com/v1/pages", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${notionToken}`,
      "Content-Type": "application/json",
      "Notion-Version": "2022-06-28",
    },
    body: JSON.stringify({
      parent: { database_id: databaseId },
      properties: {
        Name: {
          title: [{ text: { content: email } }],
        },
        User_ID: {
          rich_text: [{ text: { content: userId } }],
        },
        Email: {
          rich_text: [{ text: { content: email } }],
        },
        Created_At: {
          date: { start: createdAtStr },
        },
        Plan_Key: {
          select: { name: "Trial" },
        },
        Max_Active_Clients: {
          number: 2,
        },
        Trial_Start_Date: {
          date: { start: trialStartStr },
        },
        Trial_End_Date: {
          date: { start: trialEndStr },
        },
        Subscription_Status: {
          select: { name: "Active" },
        },
      },
    }),
  });

  if (!response.ok) {
    const errText = await response.text();
    throw new Error(`Notion API error (${response.status}): ${errText}`);
  }

  return response.json();
}

export async function onRequestPost({ request, env }) {
  try {
    const body = await request.json();
    const rawEmail = body.Email || body.email || "";
    const password = body.password || "";
    const cleanEmail = String(rawEmail).toLowerCase().trim();

    if (!EMAIL_REGEX.test(cleanEmail)) {
      return Response.json(
        { error: "Please enter a valid email address." },
        { status: 400 }
      );
    }
    if (!password || String(password).length < 8) {
      return Response.json(
        { error: "Password must be at least 8 characters in length." },
        { status: 400 }
      );
    }

    const existing = await env.DB.prepare("SELECT id FROM Users WHERE Email = ?")
      .bind(cleanEmail)
      .first();

    if (existing) {
      return Response.json(
        {
          error:
            "An account with this email address already exists. Please sign in instead.",
        },
        { status: 409 }
      );
    }

    const userId = generateUserId();
    const { hashHex, saltHex } = await hashPassword(password);

    const result = await env.DB.prepare(
      "INSERT INTO Users (Email, User_ID, password_hash, salt) VALUES (?, ?, ?, ?)"
    )
      .bind(cleanEmail, userId, hashHex, saltHex)
      .run();

    const notionToken = env.NOTION_TOKEN || env.NOTION_API_KEY;
    const notionUsersDbId = env.NOTION_USERS_DB_ID;

    let notionSynced = false;
    let notionError = null;

    if (notionToken && notionUsersDbId) {
      try {
        await createNotionUser({
          notionToken,
          databaseId: notionUsersDbId,
          userId,
          email: cleanEmail,
        });
        notionSynced = true;
      } catch (notionErr) {
        notionError = notionErr.message;
      }
    } else {
      notionError =
        "Missing NOTION_TOKEN or NOTION_USERS_DB_ID in environment variables.";
    }

    const cookie = await createSessionCookie(
      result.meta.last_row_id,
      cleanEmail,
      env.JWT_SECRET
    );

    return new Response(
      JSON.stringify({
        success: true,
        Email: cleanEmail,
        User_ID: userId,
        uid: userId,
        notionSynced,
        notionError,
      }),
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
