import { hashPassword, createSessionCookie } from "./_crypto.js";

export async function onRequestPost({ request, env }) {
  try {
    const body = await request.json();
    const rawEmail = body?.email ?? body?.Email;
    const password = body?.password;

    if (!rawEmail || !password) {
      return Response.json(
        { error: "Please enter both your email address and password." },
        { status: 400 }
      );
    }

    const cleanEmail = String(rawEmail).toLowerCase().trim();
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

    const userEmail = user.Email || user.email || cleanEmail;
    const cookie = await createSessionCookie(user.id, userEmail, env.JWT_SECRET);

    return new Response(
      JSON.stringify({ success: true, email: userEmail }),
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
