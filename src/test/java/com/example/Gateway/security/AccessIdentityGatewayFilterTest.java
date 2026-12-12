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
import java.util.List;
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
	void passwordResetWithoutTokenPassesFilter() {
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.post("/api/v1/auth/password/reset")
						.header(AccessIdentityGatewayFilter.MEMBER_ID_HEADER, MEMBER_ID)
						.header(AccessIdentityGatewayFilter.MEMBER_UUID_HEADER, MEMBER_ID)
						.header(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER, "spoofed")
						.build());
		AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

		filter.filter(exchange, next -> {
			forwarded.set(next);
			return Mono.empty();
		}).block();

		HttpHeaders headers = forwarded.get().getRequest().getHeaders();
		assertThat(headers.getFirst(AccessIdentityGatewayFilter.MEMBER_ID_HEADER)).isNull();
		assertThat(headers.getFirst(AccessIdentityGatewayFilter.MEMBER_UUID_HEADER)).isNull();
		assertThat(headers.getFirst(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER)).isNull();
		assertThat(exchange.getResponse().getStatusCode()).isNull();
	}

	@Test
	void socialSignupAndLoginWithoutTokenPassOnlyForMemberPaths() {
		List<String> openPaths = List.of(
				"/api/v1/auth/social/signup",
				"/api/v1/auth/social/login",
				"/user-service/api/v1/auth/social/signup",
				"/user-service/api/v1/auth/social/login",
				"/api/v1/auth/social/login/");
		for (String path : openPaths) {
			MockServerWebExchange exchange = MockServerWebExchange.from(
					MockServerHttpRequest.post(path)
							.header(AccessIdentityGatewayFilter.MEMBER_ID_HEADER, "spoofed")
							.header(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER, "spoofed")
							.build());
			AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

			filter.filter(exchange, next -> {
				forwarded.set(next);
				return Mono.empty();
			}).block();

			assertThat(forwarded.get()).as(path).isNotNull();
			assertThat(forwarded.get().getRequest().getHeaders()
					.getFirst(AccessIdentityGatewayFilter.MEMBER_ID_HEADER)).as(path).isNull();
			assertThat(forwarded.get().getRequest().getHeaders()
					.getFirst(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER)).as(path).isNull();
			assertThat(exchange.getResponse().getStatusCode()).as(path).isNull();
		}

		List<MockServerHttpRequest> closed = List.of(
				MockServerHttpRequest.post("/backend-product/api/v1/auth/social/login").build(),
				MockServerHttpRequest.post("/backend-chat/api/v1/auth/social/signup").build(),
				MockServerHttpRequest.post("/backend-payment/api/v1/auth/social/login").build(),
				MockServerHttpRequest.get("/api/v1/auth/social/login").build(),
				MockServerHttpRequest.get("/user-service/api/v1/auth/social/signup").build(),
				MockServerHttpRequest.patch("/api/v1/auth/social/login").build(),
				MockServerHttpRequest.delete("/user-service/api/v1/auth/social/login").build(),
				MockServerHttpRequest.post("/api/v1/auth/social/logout").build(),
				MockServerHttpRequest.post("/api/v1/auth/social/login/extra").build(),
				MockServerHttpRequest.post("/user-service/api/v1/auth/social/signup/extra").build());
		for (MockServerHttpRequest request : closed) {
			MockServerWebExchange exchange = MockServerWebExchange.from(request);
			AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

			filter.filter(exchange, next -> {
				forwarded.set(next);
				return Mono.empty();
			}).block();

			assertThat(forwarded.get()).as(request.getMethod() + " " + request.getURI().getPath()).isNull();
			assertThat(exchange.getResponse().getStatusCode())
					.as(request.getMethod() + " " + request.getURI().getPath())
					.isEqualTo(HttpStatus.UNAUTHORIZED);
		}
	}

	@Test
	void passwordChangeWithoutTokenIsUnauthorized() {
		MockServerWebExchange exchange = MockServerWebExchange.from(
				MockServerHttpRequest.patch("/api/v1/auth/password").build());
		AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

		filter.filter(exchange, next -> {
			forwarded.set(next);
			return Mono.empty();
		}).block();

		assertThat(forwarded.get()).isNull();
		assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
	}

	@Test
	void servicePrefixesKeepPasswordResetPublicAndPasswordChangeProtected() {
		String[] prefixes = {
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
				"/backend-utility"
		};
		for (String prefix : prefixes) {
			String resetPath = prefix + "/api/v1/auth/password/reset";
			String changePath = prefix + "/api/v1/auth/password";
			assertThat(AccessIdentityGatewayFilter.businessPath(resetPath))
					.isEqualTo("/api/v1/auth/password/reset");
			assertThat(AccessIdentityGatewayFilter.businessPath(changePath))
					.isEqualTo("/api/v1/auth/password");

			MockServerWebExchange resetExchange = MockServerWebExchange.from(
					MockServerHttpRequest.post(resetPath).build());
			AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
			filter.filter(resetExchange, next -> {
				forwarded.set(next);
				return Mono.empty();
			}).block();
			assertThat(forwarded.get()).as(resetPath).isNotNull();
			assertThat(resetExchange.getResponse().getStatusCode()).as(resetPath).isNull();

			MockServerWebExchange changeExchange = MockServerWebExchange.from(
					MockServerHttpRequest.patch(changePath).build());
			AtomicReference<ServerWebExchange> blocked = new AtomicReference<>();
			filter.filter(changeExchange, next -> {
				blocked.set(next);
				return Mono.empty();
			}).block();
			assertThat(blocked.get()).as(changePath).isNull();
			assertThat(changeExchange.getResponse().getStatusCode()).as(changePath)
					.isEqualTo(HttpStatus.UNAUTHORIZED);
		}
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
	void publicProfileDoesNotRequireAccessTokenWithOrWithoutServicePrefix() {
		for (String path : List.of(
				"/api/v1/users/" + MEMBER_ID + "/public-profile",
				"/user-service/api/v1/users/" + MEMBER_ID + "/public-profile",
				"/api/v1/users/" + MEMBER_ID.toUpperCase() + "/public-profile")) {
			MockServerWebExchange exchange = MockServerWebExchange.from(
					MockServerHttpRequest.get(path)
							.header(AccessIdentityGatewayFilter.MEMBER_ID_HEADER, "spoofed")
							.build());
			AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

			filter.filter(exchange, next -> {
				forwarded.set(next);
				return Mono.empty();
			}).block();

			assertThat(forwarded.get()).isNotNull();
			assertThat(forwarded.get().getRequest().getHeaders()
					.getFirst(AccessIdentityGatewayFilter.MEMBER_ID_HEADER)).isNull();
			assertThat(exchange.getResponse().getStatusCode()).isNull();
		}
	}

	@Test
	void ownProfileUpdateAndWithdrawalWithoutTokenAreUnauthorized() {
		List<MockServerHttpRequest> requests = List.of(
				MockServerHttpRequest.get("/api/v1/users/" + MEMBER_ID).build(),
				MockServerHttpRequest.get("/user-service/api/v1/users/" + MEMBER_ID).build(),
				MockServerHttpRequest.patch("/api/v1/users/" + MEMBER_ID).build(),
				MockServerHttpRequest.patch("/user-service/api/v1/users/" + MEMBER_ID).build(),
				MockServerHttpRequest.delete("/api/v1/users/" + MEMBER_ID).build(),
				MockServerHttpRequest.delete("/user-service/api/v1/users/" + MEMBER_ID).build(),
				MockServerHttpRequest.get("/api/v1/users/public-profile").build(),
				MockServerHttpRequest.get("/api/v1/users/" + MEMBER_ID + "/public-profile/extra").build(),
				MockServerHttpRequest.get("/user-service/api/v1/users/not-a-uuid/public-profile").build(),
				MockServerHttpRequest.post("/api/v1/users/" + MEMBER_ID + "/public-profile").build());
		for (MockServerHttpRequest request : requests) {
			MockServerWebExchange exchange = MockServerWebExchange.from(request);
			AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

			filter.filter(exchange, next -> {
				forwarded.set(next);
				return Mono.empty();
			}).block();

			assertThat(forwarded.get()).isNull();
			assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
		}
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
