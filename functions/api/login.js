import { verifyPassword, createSessionCookie } from "./_crypto.js";

export async function onRequestPost({ request, env }) {
  try {
    const body = await request.json();
    const rawEmail = body.Email || body.email || "";
    const password = body.password || "";

    if (!rawEmail || !password) {
      return Response.json(
        { error: "Please enter both your email address and password." },
        { status: 400 }
      );
    }

    const cleanEmail = rawEmail.toLowerCase().trim();
    const user = await env.DB.prepare(
      "SELECT * FROM Users WHERE Email = ?"
    )
      .bind(cleanEmail)
      .first();

    if (!user) {
      return Response.json(
        { error: "Invalid email address or password." },
        { status: 401 }
      );
    }

    const isValid = await verifyPassword(
      password,
      user.password_hash,
      user.salt
    );
    if (!isValid) {
      return Response.json(
        { error: "Invalid email address or password." },
        { status: 401 }
      );
    }

    const userId = user.User_ID || user.uid || "";
    const cookie = await createSessionCookie(
      user.id,
      user.Email,
      env.JWT_SECRET
    );

    return new Response(
      JSON.stringify({
        success: true,
        Email: user.Email,
        User_ID: userId,
        uid: userId,
      }),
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
      { error: "Sign in failed: " + err.message },
      { status: 500 }
    );
  }
}
