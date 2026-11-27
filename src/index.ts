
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
    version: "1.0.0",
  });

  const props = getMcpAuthContext()?.props as Props | undefined;

  // Visa orderverktyget endast för godkänd inloggad användare.
  const authorized =
    typeof props?.email === "string" &&
    typeof env.ALLOWED_EMAIL === "string" &&
    props.email.trim().toLowerCase() ===
      env.ALLOWED_EMAIL.trim().toLowerCase();

  if (authorized) {
    server.registerTool(
      "getOngoingOrders",
      {
        description:
          "Read-only: Hämta order från GP-Last Ongoing WMS. " +
          "Används för att matcha fraktsedelsnummer, " +
          "godsägare och order-ID mot transportfakturor.",
        inputSchema: z.object({
          orderIdFrom: z.number().int().positive()
            .describe("Lägsta order-ID att söka från."),
          maxOrdersToGet: z.number().int()
            .min(1).max(100).default(10)
            .describe("Max antal order att hämta, 1–100."),
        }),
      },
      async ({ orderIdFrom, maxOrdersToGet }) => {
        try {
          if (!env.ORDERLOOKUP_TOKEN || !env.ORDERLOOKUP_URL) {
            throw new Error("Orderlookup är inte konfigurerad.");
          }

          const url = new URL("/orders", env.ORDERLOOKUP_URL);
          url.searchParams.set("orderIdFrom", String(orderIdFrom));
          url.searchParams.set(
            "maxOrdersToGet",
            String(maxOrdersToGet)
          );

          const response = await env.ORDERLOOKUP.fetch(url.toString(), {
            method: "GET",
            headers: {
              Authorization: `Bearer ${env.ORDERLOOKUP_TOKEN}`,
              Accept: "application/json",
            },
            signal: AbortSignal.timeout(20000),
          });

          if (!response.ok) {
            throw new Error(
              `Orderlookup svarade med HTTP ${response.status}`
            );
          }

          const orders = await response.json();

          return {
            content: [{
              type: "text",
              text: JSON.stringify(orders),
            }],
          };
        } catch (error) {
          console.error("Orderlookup failed:", error);

          return {
            isError: true,
            content: [{
              type: "text",
              text: "Det gick inte att hämta order från Ongoing. " +
                "Kontrollera anslutningen och Worker-loggarna.",
            }],
          };
        }
      }
    );
  }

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
