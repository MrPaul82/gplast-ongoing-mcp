
import { Buffer } from "node:buffer";
import type { AuthRequest, OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import {
    addApprovedClient,
    createOAuthState,
    fetchUpstreamAuthToken,
    generateCSRFProtection,
    getUpstreamAuthorizeUrl,
    isClientApproved,
    OAuthError,
    type Props,
    renderApprovalDialog,
    validateCSRFToken,
    validateOAuthState,
} from "./workers-oauth-utils";

type EnvWithOauth = Env & {
    OAUTH_PROVIDER: OAuthHelpers;
};

export async function handleAccessRequest(
    request: Request,
    env: EnvWithOauth,
    _ctx: ExecutionContext,
) {
    const { pathname, searchParams } = new URL(request.url);

    if (request.method === "GET" && pathname === "/authorize") {
        const oauthReqInfo =
            await env.OAUTH_PROVIDER.parseAuthRequest(request);

        const { clientId } = oauthReqInfo;

        if (!clientId) {
            return new Response("Invalid request", { status: 400 });
        }

        if (
            await isClientApproved(
                request,
                clientId,
                env.COOKIE_ENCRYPTION_KEY,
            )
        ) {
            const { stateToken, codeChallenge } =
                await createOAuthState(
                    oauthReqInfo,
                    env.OAUTH_KV,
                    env.COOKIE_ENCRYPTION_KEY,
                );

            return redirectToAccess(
                request,
                env,
                stateToken,
                codeChallenge,
            );
        }

        const { token: csrfToken, setCookie } =
            generateCSRFProtection();

        return renderApprovalDialog(request, {
            client: await env.OAUTH_PROVIDER.lookupClient(clientId),
            csrfToken,
            server: {
                description:
                    "Secure read-only integration with Ongoing WMS.",
                name: "GP-Last Ongoing MCP Test v2.1",
            },
            setCookie,
            state: { oauthReqInfo },
        });
    }

    if (request.method === "POST" && pathname === "/authorize") {
        try {
            const formData = await request.formData();

            const csrfResult =
                validateCSRFToken(formData, request);

            const encodedState = formData.get("state");

            if (!encodedState || typeof encodedState !== "string") {
                return new Response("Missing state in form data", {
                    status: 400,
                });
            }

            let state: { oauthReqInfo?: AuthRequest };

            try {
                state = JSON.parse(atob(encodedState));
            } catch {
                return new Response("Invalid state data", {
                    status: 400,
                });
            }

            if (!state.oauthReqInfo || !state.oauthReqInfo.clientId) {
                return new Response("Invalid request", {
                    status: 400,
                });
            }

            const approvedClientCookie =
                await addApprovedClient(
                    request,
                    state.oauthReqInfo.clientId,
                    env.COOKIE_ENCRYPTION_KEY,
                );

            const { stateToken, codeChallenge } =
                await createOAuthState(
                    state.oauthReqInfo,
                    env.OAUTH_KV,
                    env.COOKIE_ENCRYPTION_KEY,
                );

            const redirectHeaders = new Headers();

            redirectHeaders.append(
                "Set-Cookie",
                approvedClientCookie,
            );

            redirectHeaders.append(
                "Set-Cookie",
                csrfResult.clearCookie,
            );

            return redirectToAccess(
                request,
                env,
                stateToken,
                codeChallenge,
                redirectHeaders,
            );
        } catch (error: unknown) {
            console.error("POST /authorize error:", error);

            if (error instanceof OAuthError) {
                return error.toResponse();
            }

            return new Response("Internal authorization error", {
                status: 500,
            });
        }
    }

    if (request.method === "GET" && pathname === "/callback") {
        try {
            const { oauthReqInfo, codeVerifier } =
                await validateOAuthState(
                    request,
                    env.OAUTH_KV,
                    env.COOKIE_ENCRYPTION_KEY,
                );

            if (!oauthReqInfo.clientId) {
                return new Response("Invalid OAuth request data", {
                    status: 400,
                });
            }

            const [accessToken, idToken, errResponse] =
                await fetchUpstreamAuthToken({
                    client_id: env.ACCESS_CLIENT_ID,
                    client_secret: env.ACCESS_CLIENT_SECRET,
                    code: searchParams.get("code") ?? undefined,
                    redirect_uri: new URL(
                        "/callback",
                        request.url,
                    ).href,
                    upstream_url: env.ACCESS_TOKEN_URL,
                    code_verifier: codeVerifier,
                });

            if (errResponse) {
                return errResponse;
            }

            const claims = await verifyToken(env, idToken);

            const user = {
                email: claims.email,
                name: claims.name || claims.email,
                sub: claims.sub,
            };

            const { redirectTo } =
                await env.OAUTH_PROVIDER.completeAuthorization({
                    metadata: {
                        label: user.name,
                    },
                    props: {
                        accessToken,
                        email: user.email,
                        login: user.sub,
                        name: user.name,
                    } as Props,
                    request: oauthReqInfo,
                    scope: oauthReqInfo.scope,
                    userId: user.sub,
                });

            return Response.redirect(redirectTo, 302);

        } catch (error: unknown) {
            console.error("GET /callback error:", error);

            if (error instanceof OAuthError) {
                return error.toResponse();
            }

            return new Response("OAuth authentication failed", {
                status: 403,
            });
        }
    }

    return new Response("Not Found", { status: 404 });
}

function redirectToAccess(
    request: Request,
    env: Env,
    stateToken: string,
    codeChallenge: string,
    extraHeaders: Headers = new Headers(),
): Response {
    const headers = new Headers(extraHeaders);

    const authorizeUrl = getUpstreamAuthorizeUrl({
        client_id: env.ACCESS_CLIENT_ID,
        code_challenge: codeChallenge,
        redirect_uri: new URL("/callback", request.url).href,
        scope: "openid email profile",
        state: stateToken,
        upstream_url: env.ACCESS_AUTHORIZATION_URL,
    });

    headers.set("Location", authorizeUrl);

    return new Response(null, {
        headers,
        status: 302,
    });
}

async function fetchAccessPublicKey(env: Env, kid: string) {
    if (!env.ACCESS_JWKS_URL) {
        throw new Error("Access JWKS URL not provided");
    }

    const response = await fetch(env.ACCESS_JWKS_URL);

    if (!response.ok) {
        throw new Error("Unable to fetch Access public keys");
    }

    const result = (await response.json()) as {
        keys: (JsonWebKey & { kid: string })[];
    };

    if (!Array.isArray(result.keys)) {
        throw new Error("Invalid JWKS response");
    }

    const jwk = result.keys.find((key) => key.kid === kid);

    if (!jwk) {
        throw new Error("JWT signing key not found");
    }

    return crypto.subtle.importKey(
        "jwk",
        jwk,
        {
            hash: "SHA-256",
            name: "RSASSA-PKCS1-v1_5",
        },
        false,
        ["verify"],
    );
}

function parseJWT(token: string) {
    const tokenParts = token.split(".");

    if (tokenParts.length !== 3) {
        throw new Error("Invalid JWT format");
    }

    return {
        data: `${tokenParts[0]}.${tokenParts[1]}`,
        header: JSON.parse(
            Buffer.from(tokenParts[0], "base64url").toString(),
        ),
        payload: JSON.parse(
            Buffer.from(tokenParts[1], "base64url").toString(),
        ),
        signature: tokenParts[2],
    };
}

async function verifyToken(env: Env, token: string) {
    const jwt = parseJWT(token);

    if (
        jwt.header.alg !== "RS256" ||
        typeof jwt.header.kid !== "string"
    ) {
        throw new Error("Invalid JWT header");
    }

    const key = await fetchAccessPublicKey(
        env,
        jwt.header.kid,
    );

    const verified = await crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5",
        key,
        Buffer.from(jwt.signature, "base64url"),
        Buffer.from(jwt.data),
    );

    if (!verified) {
        throw new Error("Invalid token signature");
    }

    const claims = jwt.payload;
    const now = Math.floor(Date.now() / 1000);

    if (!Number.isFinite(claims.exp) || claims.exp <= now) {
        throw new Error("Expired or invalid token");
    }

    if (
        claims.nbf !== undefined &&
        (!Number.isFinite(claims.nbf) || claims.nbf > now)
    ) {
        throw new Error("Token not yet valid");
    }

    const issuer = (
        env as Env & { ACCESS_ISSUER?: string }
    ).ACCESS_ISSUER;

    if (!issuer || claims.iss !== issuer) {
        throw new Error("Invalid token issuer");
    }

    const audience = Array.isArray(claims.aud)
        ? claims.aud
        : [claims.aud];

    if (!audience.includes(env.ACCESS_CLIENT_ID)) {
        throw new Error("Invalid token audience");
    }

    if (
        (audience.length > 1 || claims.azp !== undefined) &&
        claims.azp !== env.ACCESS_CLIENT_ID
    ) {
        throw new Error("Invalid authorized party");
    }

    if (
        typeof claims.email !== "string" ||
        claims.email.trim().toLowerCase() !==
            env.ALLOWED_EMAIL.trim().toLowerCase()
    ) {
        throw new Error("Unauthorized email");
    }

    if (typeof claims.sub !== "string" || !claims.sub) {
        throw new Error("Invalid token subject");
    }

    return claims;
}
