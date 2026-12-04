package com.example.Gateway.security;

import reactor.core.publisher.Mono;

public interface RevokedAccessTokenLookup {

	Mono<Boolean> isRevoked(String tokenId);
}
