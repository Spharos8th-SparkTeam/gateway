package com.example.Gateway.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Collection;
import java.util.Date;
import java.util.UUID;

@Component
public class GatewayTokenCodec {

	private final SecretKey accessKey;
	private final SecretKey internalKey;
	private final String issuer;
	private final String audience;
	private final Duration internalTtl;

	public GatewayTokenCodec(GatewayAuthProperties properties) {
		this.accessKey = hmac(properties.getAccessTokenSecret(), "gateway.auth.access-token-secret");
		this.internalKey = hmac(properties.getInternalTokenSecret(), "gateway.auth.internal-token-secret");
		if (properties.getAccessTokenSecret().equals(properties.getInternalTokenSecret())) {
			throw new IllegalStateException("액세스 토큰 비밀과 내부 토큰 비밀은 달라야 합니다.");
		}
		Duration ttl = properties.getInternalTokenTtl() == null ? Duration.ofSeconds(60) : properties.getInternalTokenTtl();
		if (ttl.isZero() || ttl.isNegative() || ttl.compareTo(Duration.ofMinutes(5)) > 0) {
			throw new IllegalStateException("gateway.auth.internal-token-ttl 은 5분 이하이어야 합니다.");
		}
		this.internalTtl = ttl;
		this.issuer = blankToNull(properties.getIssuer());
		this.audience = blankToNull(properties.getAudience());
	}

	public AccessIdentity parseAccessToken(String token) {
		try {
			Claims claims = Jwts.parser().verifyWith(accessKey).build().parseSignedClaims(token).getPayload();
			String memberId = claims.getSubject();
			if (!isUuid(memberId) || claims.getExpiration() == null) {
				throw new InvalidAccessTokenException();
			}
			if (issuer != null && !issuer.equals(claims.getIssuer())) {
				throw new InvalidAccessTokenException();
			}
			if (audience != null && !audienceContains(claims.getAudience(), audience)) {
				throw new InvalidAccessTokenException();
			}
			return new AccessIdentity(memberId, blankToNull(claims.getId()));
		} catch (JwtException | IllegalArgumentException exception) {
			throw new InvalidAccessTokenException();
		}
	}

	public String issueInternalToken(String memberId) {
		Instant now = Instant.now();
		return Jwts.builder()
				.id(UUID.randomUUID().toString())
				.subject(memberId)
				.claim("memberId", memberId)
				.issuedAt(Date.from(now))
				.expiration(Date.from(now.plus(internalTtl)))
				.signWith(internalKey)
				.compact();
	}

	private static SecretKey hmac(String secret, String name) {
		byte[] decoded = decode(secret, name);
		if (decoded.length < 32) {
			throw new IllegalStateException(name + " 는 HS256용으로 32바이트 이상이어야 합니다.");
		}
		return Keys.hmacShaKeyFor(decoded);
	}

	private static byte[] decode(String secret, String name) {
		if (secret == null || secret.isBlank()) {
			throw new IllegalStateException(name + " 가 없습니다.");
		}
		try {
			return Base64.getDecoder().decode(secret.trim());
		} catch (IllegalArgumentException exception) {
			throw new IllegalStateException(name + " 는 Base64여야 합니다.");
		}
	}

	private static boolean audienceContains(Collection<String> audience, String expected) {
		return audience != null && audience.contains(expected);
	}

	private static boolean isUuid(String value) {
		if (value == null || value.isBlank()) {
			return false;
		}
		try {
			UUID.fromString(value);
			return true;
		} catch (IllegalArgumentException exception) {
			return false;
		}
	}

	private static String blankToNull(String value) {
		return value == null || value.isBlank() ? null : value;
	}

	public record AccessIdentity(String memberId, String tokenId) {
	}

	public static class InvalidAccessTokenException extends RuntimeException {
	}
}
