package com.example.Gateway.security;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class AccessIdentityGatewayFilterTest {

	private static final String MEMBER_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

	private final GatewayTokenCodec tokenCodec = tokenCodec();
	private final AccessIdentityGatewayFilter filter = new AccessIdentityGatewayFilter(
			tokenCodec,
			tokenId -> Mono.just("revoked-token".equals(tokenId)));

	@Test
	void loginDoesNotRequireAccessTokenAndDropsSpoofedMemberHeader() {
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.post("/user-service/api/v1/auth/login")
						.header(AccessIdentityGatewayFilter.MEMBER_ID_HEADER, MEMBER_ID)
						.build());
		AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

		filter.filter(exchange, next -> {
			forwarded.set(next);
			return Mono.empty();
		}).block();

		assertThat(forwarded.get().getRequest().getHeaders().getFirst(AccessIdentityGatewayFilter.MEMBER_ID_HEADER))
				.isNull();
		assertThat(exchange.getResponse().getStatusCode()).isNull();
	}

	@Test
	void protectedRequestWithoutTokenIsUnauthorized() {
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.get("/api/v1/users/" + MEMBER_ID).build());
		AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

		filter.filter(exchange, next -> {
			forwarded.set(next);
			return Mono.empty();
		}).block();

		assertThat(forwarded.get()).isNull();
		assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
	}

	@Test
	void validTokenIsForwardedAsMemberHeaderAndKeepsAuthorization() {
		String token = accessToken(null);
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.get("/backend-chat/api/v1/chats")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
						.header(AccessIdentityGatewayFilter.MEMBER_ID_HEADER, "spoofed")
						.build());
		AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

		filter.filter(exchange, next -> {
			forwarded.set(next);
			return Mono.empty();
		}).block();

		HttpHeaders headers = forwarded.get().getRequest().getHeaders();
		assertThat(headers.getFirst(AccessIdentityGatewayFilter.MEMBER_ID_HEADER)).isEqualTo(MEMBER_ID);
		assertThat(headers.getFirst(AccessIdentityGatewayFilter.MEMBER_UUID_HEADER)).isEqualTo(MEMBER_ID);
		assertThat(headers.getFirst(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER)).isNotBlank();
		assertThat(headers.getFirst(HttpHeaders.AUTHORIZATION)).isEqualTo("Bearer " + token);
		assertThat(tokenCodec.parseAccessToken(token).memberId()).isEqualTo(MEMBER_ID);
	}

	@Test
	void cancelReasonsRequireLoginAndForwardMemberHeaders() {
		String token = accessToken(null);
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.get("/api/v1/cancel-reasons")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
						.build());
		AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

		filter.filter(exchange, next -> {
			forwarded.set(next);
			return Mono.empty();
		}).block();

		HttpHeaders headers = forwarded.get().getRequest().getHeaders();
		assertThat(headers.getFirst(AccessIdentityGatewayFilter.MEMBER_UUID_HEADER)).isEqualTo(MEMBER_ID);
		assertThat(headers.getFirst(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER)).isNotBlank();
		assertThat(exchange.getResponse().getStatusCode()).isNull();
	}

	@Test
	void cancelReasonsWithoutTokenAreUnauthorized() {
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.get("/api/v1/cancel-reasons").build());

		filter.filter(exchange, next -> Mono.empty()).block();

		assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
	}

	@Test
	void chatWebSocketHandshakeDropsSpoofedMemberHeader() {
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.get("/ws")
						.header(HttpHeaders.UPGRADE, "websocket")
						.header(HttpHeaders.CONNECTION, "Upgrade")
						.header(AccessIdentityGatewayFilter.MEMBER_UUID_HEADER, MEMBER_ID)
						.header(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER, "spoofed")
						.build());
		AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

		filter.filter(exchange, next -> {
			forwarded.set(next);
			return Mono.empty();
		}).block();

		HttpHeaders headers = forwarded.get().getRequest().getHeaders();
		assertThat(headers.getFirst(AccessIdentityGatewayFilter.MEMBER_UUID_HEADER)).isNull();
		assertThat(headers.getFirst(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER)).isNull();
		assertThat(exchange.getResponse().getStatusCode()).isNull();
	}

	@Test
	void chatWebSocketPathWithoutUpgradeRequiresAccessToken() {
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.get("/ws").build());

		filter.filter(exchange, next -> Mono.empty()).block();

		assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
	}

	@Test
	void publishedNoticeDoesNotRequireAccessToken() {
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.get("/api/v1/notices").build());
		AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

		filter.filter(exchange, next -> {
			forwarded.set(next);
			return Mono.empty();
		}).block();

		assertThat(forwarded.get()).isNotNull();
		assertThat(exchange.getResponse().getStatusCode()).isNull();
	}

	@Test
	void revokedTokenIsUnauthorized() {
		String token = accessToken("revoked-token");
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.get("/api/v1/orders")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
						.build());

		filter.filter(exchange, next -> Mono.empty()).block();

		assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
	}

	@Test
	void productWishesRequireAccessTokenAndForwardMemberHeaders() {
		String token = accessToken(null);
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.get("/api/v1/products/wishes")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
						.build());
		AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

		filter.filter(exchange, next -> {
			forwarded.set(next);
			return Mono.empty();
		}).block();

		HttpHeaders headers = forwarded.get().getRequest().getHeaders();
		assertThat(headers.getFirst(AccessIdentityGatewayFilter.MEMBER_UUID_HEADER)).isEqualTo(MEMBER_ID);
		assertThat(headers.getFirst(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER)).isNotBlank();
		assertThat(exchange.getResponse().getStatusCode()).isNull();
	}

	@Test
	void productWishesWithoutTokenAreUnauthorized() {
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.get("/api/v1/products/wishes").build());

		filter.filter(exchange, next -> Mono.empty()).block();

		assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
	}

	@Test
	void publicProductEndpointsDoNotRequireAccessToken() {
		MockServerWebExchange listExchange = MockServerWebExchange.from(
				MockServerHttpRequest.get("/api/v1/products").build());
		AtomicReference<ServerWebExchange> listForwarded = new AtomicReference<>();

		filter.filter(listExchange, next -> {
			listForwarded.set(next);
			return Mono.empty();
		}).block();

		assertThat(listForwarded.get()).isNotNull();
		assertThat(listExchange.getResponse().getStatusCode()).isNull();

		MockServerWebExchange detailExchange = MockServerWebExchange.from(
				MockServerHttpRequest.get("/api/v1/products/" + UUID.randomUUID()).build());
		AtomicReference<ServerWebExchange> detailForwarded = new AtomicReference<>();

		filter.filter(detailExchange, next -> {
			detailForwarded.set(next);
			return Mono.empty();
		}).block();

		assertThat(detailForwarded.get()).isNotNull();
		assertThat(detailExchange.getResponse().getStatusCode()).isNull();
	}

	@Test
	void stripeWebhookDoesNotRequireAccessTokenAndKeepsSignatureAndBody() {
		String signature = "t=1710000000,v1=test_signature";
		String payload = "{\"id\":\"evt_test\",\"type\":\"checkout.session.completed\"}";
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.post("/api/v1/payments/webhooks/stripe")
						.header("Stripe-Signature", signature)
						.header(AccessIdentityGatewayFilter.MEMBER_UUID_HEADER, MEMBER_ID)
						.header(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER, "spoofed")
						.body(payload));
		AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

		filter.filter(exchange, next -> {
			forwarded.set(next);
			return Mono.empty();
		}).block();

		HttpHeaders headers = forwarded.get().getRequest().getHeaders();
		assertThat(headers.getFirst("Stripe-Signature")).isEqualTo(signature);
		assertThat(headers.getFirst(AccessIdentityGatewayFilter.MEMBER_UUID_HEADER)).isNull();
		assertThat(headers.getFirst(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER)).isNull();
		assertThat(forwarded.get().getRequest().getBody()).isNotNull();
		assertThat(exchange.getResponse().getStatusCode()).isNull();
	}

	@Test
	void stripeWebhookViaServicePrefixDoesNotRequireAccessToken() {
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.post("/backend-payment/api/v1/payments/webhooks/stripe")
						.header("Stripe-Signature", "t=1,v1=abc")
						.body("{}"));
		AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

		filter.filter(exchange, next -> {
			forwarded.set(next);
			return Mono.empty();
		}).block();

		assertThat(forwarded.get()).isNotNull();
		assertThat(forwarded.get().getRequest().getHeaders().getFirst("Stripe-Signature"))
				.isEqualTo("t=1,v1=abc");
		assertThat(exchange.getResponse().getStatusCode()).isNull();
	}

	@Test
	void paymentCreateWithoutTokenRemainsUnauthorized() {
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.post("/api/v1/payments")
						.body("{\"tradeUuid\":\"" + UUID.randomUUID() + "\"}"));

		filter.filter(exchange, next -> Mono.empty()).block();

		assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
	}

	@Test
	void paymentDetailWithoutTokenRemainsUnauthorized() {
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.get("/api/v1/payments/" + UUID.randomUUID()).build());

		filter.filter(exchange, next -> Mono.empty()).block();

		assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
	}

	private static String accessToken(String tokenId) {
		var builder = io.jsonwebtoken.Jwts.builder()
				.subject(MEMBER_ID)
				.issuedAt(Date.from(Instant.now()))
				.expiration(Date.from(Instant.now().plus(10, ChronoUnit.MINUTES)))
				.signWith(io.jsonwebtoken.security.Keys.hmacShaKeyFor(java.util.Base64.getDecoder().decode(
						"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")));
		if (tokenId != null) {
			builder.id(tokenId);
		}
		return builder.compact();
	}

	private static GatewayTokenCodec tokenCodec() {
		GatewayAuthProperties properties = new GatewayAuthProperties();
		properties.setAccessTokenSecret("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=");
		properties.setInternalTokenSecret("ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=");
		return new GatewayTokenCodec(properties);
	}
}
