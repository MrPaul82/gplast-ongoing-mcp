
import { env } from "cloudflare:workers";
import OAuthProvider from "@cloudflare/workers-oauth-provider";
import { McpServer } from "@modelcontextprotocol/server";
import { createMcpHandler, getMcpAuthContext } from "agents/mcp/server";
import { z } from "zod";
import { handleAccessRequest } from "./access-handler";
import type { Props } from "./workers-oauth-utils";

function createServer() {
  const server = new McpServer({
    name: "GP-Last Ongoing WMS Test",
    version: "2.1.0",
  });

  server.registerTool(
    "getOngoingOrders",
    {
      description:
        "Read-only: Sök order i GP-Last Ongoing WMS. " +
        "Sök på order-ID, godsägar-ID, kundens ordernummer, " +
        "fraktsedel eller returfraktsedel. " +
        "Kombinera godsägar-ID och ordernummer för säker matchning. " +
        "Om complete är false kan sökningen fortsätta " +
        "från nextOrderIdFrom. Ingen träff betyder inte " +
        "att ordern saknas om sökningen är ofullständig.",

      inputSchema: z.object({
        orderIdFrom: z.number().int().positive()
          .max(2147483647)
          .describe("Start-ID för sökningen"),

        orderIdTo: z.number().int().positive()
          .max(2147483647).optional()
          .describe("Valfritt slut-ID"),

        maxOrdersToGet: z.number().int()
          .min(1).max(50).default(10),

        goodsOwnerId: z.number().int().positive()
          .max(2147483647).optional()
          .describe("Godsägar-ID i Ongoing"),

        orderNumber: z.string().trim().min(1)
          .max(200).optional()
          .describe("Kundens ordernummer"),

        wayBill: z.string().trim().min(1)
          .max(200).optional()
          .describe("Fraktsedelsnummer"),

        returnWayBill: z.string().trim().min(1)
          .max(200).optional()
          .describe("Returfraktsedelsnummer"),
      }),
    },

    async ({
      orderIdFrom,
      orderIdTo,
      maxOrdersToGet,
      goodsOwnerId,
      orderNumber,
      wayBill,
      returnWayBill,
    }) => {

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

      if (orderNumber && !goodsOwnerId) {
        return {
          isError: true,
          content: [{
            type: "text" as const,
            text: "Godsägar-ID krävs vid sökning på ordernummer.",
          }],
        };
      }

      if (orderIdTo !== undefined &&
          orderIdTo < orderIdFrom) {
        return {
          isError: true,
          content: [{
            type: "text" as const,
            text: "Slut-ID får inte vara lägre än start-ID.",
          }],
        };
      }

      try {
        if (!env.ORDERLOOKUP_TOKEN || !env.ORDERLOOKUP) {
          throw new Error(
            "Orderlookup är inte konfigurerad."
          );
        }

        const url = new URL(
          "/orders",
          "https://gplast-ongoing-orderlookup-test.paul-andersson.workers.dev"
        );

        url.searchParams.set(
          "orderIdFrom", String(orderIdFrom)
        );

        url.searchParams.set(
          "maxOrdersToGet", String(maxOrdersToGet)
        );

        if (orderIdTo !== undefined) {
          url.searchParams.set(
            "orderIdTo", String(orderIdTo)
          );
        }

        if (goodsOwnerId !== undefined) {
          url.searchParams.set(
            "goodsOwnerId", String(goodsOwnerId)
          );
        }

        if (orderNumber) {
          url.searchParams.set(
            "orderNumber", orderNumber
          );
        }

        if (wayBill) {
          url.searchParams.set(
            "wayBill", wayBill
          );
        }

        if (returnWayBill) {
          url.searchParams.set(
            "returnWayBill", returnWayBill
          );
        }

        const response = await env.ORDERLOOKUP.fetch(
          url.toString(), {
            method: "GET",
            headers: {
              Authorization:
                `Bearer ${env.ORDERLOOKUP_TOKEN}`,
              Accept: "application/json",
            },
          }
        );

        if (!response.ok) {
          throw new Error(
            `Orderlookup HTTP ${response.status}`
          );
        }

        const orders = await response.json();

        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify(orders),
          }],
        };

      } catch (error) {
        console.error(
          "Orderlookup failed:",
          error instanceof Error ? error.name : "UnknownError"
        );

        return {
          isError: true,
          content: [{
            type: "text" as const,
            text:
              "Orderhämtningen misslyckades. " +
              "Kontrollera Worker-loggarna.",
          }],
        };
      }
    }
  );

  return server;
}

const mcpHandler = createMcpHandler(createServer);

const apiHandler = {
  fetch(
    request: Request,
    bindings: Env,
    ctx: ExecutionContext
  ) {
    return mcpHandler(request, bindings, ctx);
  },
} satisfies ExportedHandler<Env>;

export default new OAuthProvider<Env>({
  apiHandler,
  apiRoute: "/mcp",
  authorizeEndpoint: "/authorize",
  clientRegistrationEndpoint: "/register",
  defaultHandler: {
    fetch: handleAccessRequest as any
  },
  tokenEndpoint: "/token",
  resourceMetadata: {
    resource: env.MCP_RESOURCE
  },
});
