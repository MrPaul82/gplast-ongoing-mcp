
import { env } from "cloudflare:workers";
import OAuthProvider from "@cloudflare/workers-oauth-provider";
import { McpServer } from "@modelcontextprotocol/server";
import { createMcpHandler, getMcpAuthContext } from "agents/mcp/server";
import { z } from "zod";
import { handleAccessRequest } from "./access-handler";
import type { Props } from "./workers-oauth-utils";

function createServer() {
  const server = new McpServer({
    name: "GP-Last Ongoing WMS",
    version: "1.0.1",
  });

  // Registrera verktyget oavsett användare.
  // Behörigheten kontrolleras innan order hämtas.
  server.registerTool(
    "getOngoingOrders",
    {
      description:
        "Read-only: Hämta order från GP-Last Ongoing WMS.",
      inputSchema: z.object({
        orderIdFrom: z.number().int().positive(),
        maxOrdersToGet: z.number().int()
          .min(1).max(100).default(10),
      }),
    },
    async ({ orderIdFrom, maxOrdersToGet }) => {
      const props =
        getMcpAuthContext()?.props as Props | undefined;

      const authorized =
        typeof props?.email === "string" &&
        typeof env.ALLOWED_EMAIL === "string" &&
        props.email.trim().toLowerCase() ===
          env.ALLOWED_EMAIL.trim().toLowerCase();

      if (!authorized) {
        return {
          isError: true,
          content: [{
            type: "text" as const,
            text: "Åtkomst nekad. Kontrollera inloggad användare.",
          }],
        };
      }

      try {
        if (!env.ORDERLOOKUP_TOKEN || !env.ORDERLOOKUP) {
          throw new Error("Orderlookup är inte konfigurerad.");
        }

        const url = new URL(
          "/orders",
          "https://gplast-ongoing-orderlookup.paul-andersson.workers.dev"
        );

        url.searchParams.set("orderIdFrom", String(orderIdFrom));
        url.searchParams.set("maxOrdersToGet", String(maxOrdersToGet));

        const response = await env.ORDERLOOKUP.fetch(url.toString(), {
          method: "GET",
          headers: {
            Authorization: `Bearer ${env.ORDERLOOKUP_TOKEN}`,
            Accept: "application/json",
          },
        });

        if (!response.ok) {
          throw new Error(`Orderlookup HTTP ${response.status}`);
        }

        const orders = await response.json();

        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify(orders),
          }],
        };
      } catch (error) {
        console.error("Orderlookup failed:", String(error));

        return {
          isError: true,
          content: [{
            type: "text" as const,
            text: "Orderhämtningen misslyckades. Kontrollera Worker-loggarna.",
          }],
        };
      }
    }
  );

  return server;
}

const mcpHandler = createMcpHandler(createServer);

const apiHandler = {
  fetch(request: Request, bindings: Env, ctx: ExecutionContext) {
    return mcpHandler(request, bindings, ctx);
  },
} satisfies ExportedHandler<Env>;

export default new OAuthProvider<Env>({
  apiHandler,
  apiRoute: "/mcp",
  authorizeEndpoint: "/authorize",
  clientRegistrationEndpoint: "/register",
  defaultHandler: { fetch: handleAccessRequest as any },
  tokenEndpoint: "/token",
  resourceMetadata: { resource: env.MCP_RESOURCE },
});
