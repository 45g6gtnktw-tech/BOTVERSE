export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // اختبار عمل الـ Worker
    if (url.pathname === "/api/health") {
      return Response.json({
        success: true,
        message: "Silver Hat API is working"
      });
    }

    // عرض ملفات الموقع الحالية
    return env.ASSETS.fetch(request);
  }
};