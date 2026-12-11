
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return Response.json({
        success: true,
        message: "Silver Hat API is working"
      });
    }

    if (url.pathname === "/api/bots") {
      const keys = [
        env.BOT_HOSTING_API_KEY,
        env.BOT_HOSTING_API_KEY_2
      ].filter(Boolean);

      if (keys.length === 0) {
        return Response.json(
          { success: false, error: "API keys are missing" },
          { status: 500 }
        );
      }

      try {
        const results = await Promise.all(
          keys.map(async (key, index) => {
            const response = await fetch(
              "https://bot-hosting.net/api/v1/deployments",
              {
                headers: {
                  Authorization: `Bearer ${key}`
                }
              }
            );

            if (!response.ok) {
              throw new Error(`Account ${index + 1} API error`);
            }

            const data = await response.json();
            const deployments = Array.isArray(data)
              ? data
              : data.deployments || [];

            return deployments.map(bot => ({
              id: bot.id,
              name: bot.name,
              state: bot.state,
              url: bot.url || null,
              runtime: bot.runtime || null,
              account: index + 1
            }));
          })
        );

        return Response.json({
          success: true,
          bots: results.flat()
        });
      } catch {
        return Response.json(
          { success: false, error: "Could not load bots" },
          { status: 502 }
        );
      }
    }

    return env.ASSETS.fetch(request);
  }
};
