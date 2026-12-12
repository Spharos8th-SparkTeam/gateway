package com.example.Gateway.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.regex.Pattern;

@Component
public class AccessIdentityGatewayFilter implements GlobalFilter, Ordered {

	private static final Logger log = LoggerFactory.getLogger(AccessIdentityGatewayFilter.class);

	public static final String MEMBER_ID_HEADER = "X-Member-Id";
	public static final String MEMBER_UUID_HEADER = "X-Member-UUID";
	public static final String INTERNAL_TOKEN_HEADER = "X-Internal-Token";
	private static final String BEARER_PREFIX = "Bearer ";
	private static final Pattern PUBLIC_MEMBER_PROFILE = Pattern.compile(
			"^/api/v1/users/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/public-profile$");
	private static final Set<String> SERVICE_PREFIXES = Set.of(
			"/user-service",
			"/backend-product",
			"/backend-purchase-delivery",
			"/backend-chat",
			"/backend-payment",
			"/backend-settlement",
			"/backend-alarm",
			"/backend-review",
			"/backend-support",
			"/backend-moderation",
			"/backend-membership",
			"/backend-admin",
			"/backend-utility");

	private final GatewayTokenCodec tokenCodec;
	private final RevokedAccessTokenLookup revokedAccessTokenLookup;

	public AccessIdentityGatewayFilter(GatewayTokenCodec tokenCodec, RevokedAccessTokenLookup revokedAccessTokenLookup) {
		this.tokenCodec = tokenCodec;
		this.revokedAccessTokenLookup = revokedAccessTokenLookup;
	}

	@Override
	public int getOrder() {
		return -100;
	}

	@Override
	public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
		ServerHttpRequest request = exchange.getRequest();
		if (!requiresAccessToken(request)) {
			return chain.filter(withoutClientIdentity(exchange, null, null));
		}
		String token = bearerToken(request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION));
		if (token == null) {
			return unauthorized(exchange);
		}
		GatewayTokenCodec.AccessIdentity identity;
		try {
			identity = tokenCodec.parseAccessToken(token);
		} catch (GatewayTokenCodec.InvalidAccessTokenException exception) {
			return unauthorized(exchange);
		}
		Mono<Boolean> revoked = identity.tokenId() == null
				? Mono.just(false)
				: revokedAccessTokenLookup.isRevoked(identity.tokenId());
		return revoked.flatMap(value -> {
					if (Boolean.TRUE.equals(value)) {
						return unauthorized(exchange);
					}
					String internalToken = tokenCodec.issueInternalToken(identity.memberId());
					log.info("회원 키 전달: 액세스 토큰 sub={} 를 X-Member-Id 와 X-Internal-Token 으로 바꿔 {} {} 에 전달",
							identity.memberId(), request.getMethod(), request.getURI().getPath());
					return chain.filter(withoutClientIdentity(exchange, identity.memberId(), internalToken));
				})
				.onErrorResume(exception -> unauthorized(exchange));
	}

	static boolean requiresAccessToken(ServerHttpRequest request) {
		if (HttpMethod.OPTIONS.equals(request.getMethod())) {
			return false;
		}
		String path = stripTrailingSlash(request.getURI().getPath());
		if (isPublicInfrastructure(path)) {
			return false;
		}
		String businessPath = businessPath(path);
		if (isChatWebSocketHandshake(request, businessPath)) {
			return false;
		}
		// 소셜 가입·로그인은 회원 경로만 연다. businessPath는 다른 서비스 접두사도 지우므로 여기서 따로 본다.
		if (HttpMethod.POST.equals(request.getMethod()) && isMemberSocialAuthPost(path)) {
			return false;
		}
		if (HttpMethod.POST.equals(request.getMethod()) && isPublicPost(businessPath)) {
			return false;
		}
		if (HttpMethod.GET.equals(request.getMethod()) && isPublicGet(businessPath)) {
			return false;
		}
		return true;
	}

	private static boolean isChatWebSocketHandshake(ServerHttpRequest request, String path) {
		if (!"/ws".equals(path) && !path.startsWith("/ws/")) {
			return false;
		}
		String upgrade = request.getHeaders().getFirst(HttpHeaders.UPGRADE);
		return upgrade != null && "websocket".equalsIgnoreCase(upgrade);
	}

	private static boolean isMemberSocialAuthPost(String path) {
		if (isSocialAuthPost(path)) {
			return true;
		}
		String prefix = "/user-service";
		if (path.startsWith(prefix + "/")) {
			return isSocialAuthPost(path.substring(prefix.length()));
		}
		return false;
	}

	private static boolean isSocialAuthPost(String path) {
		return "/api/v1/auth/social/signup".equals(path)
				|| "/api/v1/auth/social/login".equals(path);
	}

	private static boolean isPublicPost(String path) {
		return "/api/v1/auth/signup".equals(path)
				|| "/api/v1/auth/login".equals(path)
				|| "/api/v1/auth/password/reset".equals(path)
				|| "/api/v1/email/verifications".equals(path)
				|| "/api/v1/admin/login".equals(path)
				|| "/api/v1/admin/email/verifications".equals(path)
				|| "/api/v1/admin/accounts".equals(path)
				|| "/api/v1/payments/webhooks/stripe".equals(path);
	}

	private static boolean isPublicGet(String path) {
		if ("/api/v1/products/wishes".equals(path)) {
			return false;
		}
		return "/api/v1/terms".equals(path)
				|| path.startsWith("/api/v1/terms/")
				|| "/api/v1/products".equals(path)
				|| path.startsWith("/api/v1/products/")
				|| "/api/v1/notices".equals(path)
				|| path.startsWith("/api/v1/notices/")
				|| "/api/v1/faqs".equals(path)
				|| path.startsWith("/api/v1/faqs/")
				|| "/api/v1/prohibited-items".equals(path)
				|| path.startsWith("/api/v1/prohibited-items/")
				|| "/api/v1/membership-plans".equals(path)
				|| path.startsWith("/api/v1/membership-plans/")
				|| PUBLIC_MEMBER_PROFILE.matcher(path).matches();
	}

	private static boolean isPublicInfrastructure(String path) {
		return path.equals("/swagger-ui")
				|| path.startsWith("/swagger-ui/")
				|| path.equals("/swagger-ui.html")
				|| path.equals("/index.html")
				|| path.equals("/swagger-services-config")
				|| path.matches("/[a-z0-9-]+/v3/api-docs")
				|| path.equals("/actuator/health")
				|| path.startsWith("/actuator/health/");
	}

	static String businessPath(String path) {
		for (String prefix : SERVICE_PREFIXES) {
			if (path.equals(prefix)) {
				return "/";
			}
			if (path.startsWith(prefix + "/")) {
				return path.substring(prefix.length());
			}
		}
		return path;
	}

	private static String stripTrailingSlash(String path) {
		if (path.length() > 1 && path.endsWith("/")) {
			return path.substring(0, path.length() - 1);
		}
		return path;
	}

	private static String bearerToken(String authorization) {
		if (authorization == null || !authorization.startsWith(BEARER_PREFIX)) {
			return null;
		}
		String token = authorization.substring(BEARER_PREFIX.length()).trim();
		return token.isEmpty() ? null : token;
	}

	private static ServerWebExchange withoutClientIdentity(
			ServerWebExchange exchange,
			String memberId,
			String internalToken) {
		ServerHttpRequest request = exchange.getRequest().mutate()
				.headers(headers -> {
					headers.remove(MEMBER_ID_HEADER);
					headers.remove(MEMBER_UUID_HEADER);
					headers.remove("X-User-Id");
					headers.remove("X-Account-Id");
					headers.remove("X-User-UUID");
					headers.remove(INTERNAL_TOKEN_HEADER);
					if (memberId != null) {
						headers.set(MEMBER_ID_HEADER, memberId);
						headers.set(MEMBER_UUID_HEADER, memberId);
						headers.set(INTERNAL_TOKEN_HEADER, internalToken);
					}
				})
				.build();
		return exchange.mutate().request(request).build();
	}

	private static Mono<Void> unauthorized(ServerWebExchange exchange) {
		byte[] body = "{\"code\":\"UNAUTHORIZED\",\"message\":\"인증이 필요합니다.\"}"
				.getBytes(StandardCharsets.UTF_8);
		exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
		exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
		return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(body)));
	}
}
