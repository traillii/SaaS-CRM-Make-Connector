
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
