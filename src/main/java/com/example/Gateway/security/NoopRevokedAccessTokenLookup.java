package com.example.Gateway.security;

import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

@Component
public class NoopRevokedAccessTokenLookup implements RevokedAccessTokenLookup {

	@Override
	public Mono<Boolean> isRevoked(String tokenId) {
		return Mono.just(false);
	}
}
