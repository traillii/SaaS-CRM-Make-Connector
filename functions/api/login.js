import { hashPassword, createSessionCookie } from "./_crypto.js";

export async function onRequestPost({ request, env }) {
  try {
    const { email, password } = await request.json();

    if (!email || !password) {
      return Response.json({ error: "请输入邮箱和密码" }, { status: 400 });
    }

    const cleanEmail = email.toLowerCase().trim();
    const user = await env.DB.prepare(
      "SELECT id, email, password_hash, salt FROM users WHERE email = ?"
    )
      .bind(cleanEmail)
      .first();

    if (!user) {
      return Response.json({ error: "邮箱或密码错误" }, { status: 401 });
    }

    const { hashHex } = await hashPassword(password, user.salt);
    if (hashHex !== user.password_hash) {
      return Response.json({ error: "邮箱或密码错误" }, { status: 401 });
    }

    const cookie = await createSessionCookie(user.id, user.email, env.JWT_SECRET);

    return new Response(
      JSON.stringify({ success: true, email: user.email }),
      {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Set-Cookie": cookie,
        },
      }
    );
  } catch (err) {
    return Response.json({ error: "登录失败：" + err.message }, { status: 500 });
  }
}
