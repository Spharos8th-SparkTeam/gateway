package com.example.Gateway.security;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.time.Duration;

@Component
@ConfigurationProperties(prefix = "gateway.auth")
public class GatewayAuthProperties {

	private String accessTokenSecret;
	private String internalTokenSecret;
	private String issuer = "";
	private String audience = "";
	private Duration internalTokenTtl = Duration.ofSeconds(60);

	public String getAccessTokenSecret() {
		return accessTokenSecret;
	}

	public void setAccessTokenSecret(String accessTokenSecret) {
		this.accessTokenSecret = accessTokenSecret;
	}

	public String getInternalTokenSecret() {
		return internalTokenSecret;
	}

	public void setInternalTokenSecret(String internalTokenSecret) {
		this.internalTokenSecret = internalTokenSecret;
	}

	public String getIssuer() {
		return issuer;
	}

	public void setIssuer(String issuer) {
		this.issuer = issuer;
	}

	public String getAudience() {
		return audience;
	}

	public void setAudience(String audience) {
		this.audience = audience;
	}

	public Duration getInternalTokenTtl() {
		return internalTokenTtl;
	}

	public void setInternalTokenTtl(Duration internalTokenTtl) {
		this.internalTokenTtl = internalTokenTtl;
	}
}
