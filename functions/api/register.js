import { hashPassword, createSessionCookie } from "./_crypto.js";

export async function onRequestPost({ request, env }) {
  try {
    const { email, password } = await request.json();

    if (!email || !email.includes("@")) {
      return Response.json({ error: "请输入有效的邮箱地址" }, { status: 400 });
    }
    if (!password || password.length < 8) {
      return Response.json({ error: "密码长度至少需要 8 位" }, { status: 400 });
    }

    const cleanEmail = email.toLowerCase().trim();
    const existing = await env.DB.prepare("SELECT id FROM users WHERE email = ?")
      .bind(cleanEmail)
      .first();

    if (existing) {
      return Response.json({ error: "该邮箱已注册，请直接登录" }, { status: 409 });
    }

    const { hashHex, saltHex } = await hashPassword(password);

    const result = await env.DB.prepare(
      "INSERT INTO users (email, password_hash, salt) VALUES (?, ?, ?)"
    )
      .bind(cleanEmail, hashHex, saltHex)
      .run();

    const cookie = await createSessionCookie(result.meta.last_row_id, cleanEmail, env.JWT_SECRET);

    return new Response(
      JSON.stringify({ success: true }),
      {
        status: 201,
        headers: {
          "Content-Type": "application/json",
          "Set-Cookie": cookie,
        },
      }
    );
  } catch (err) {
    return Response.json({ error: "注册失败：" + err.message }, { status: 500 });
  }
}
