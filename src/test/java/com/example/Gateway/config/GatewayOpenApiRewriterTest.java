package com.example.Gateway.config;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

class GatewayOpenApiRewriterTest {

	private final JsonMapper jsonMapper = JsonMapper.builder().build();
	private final GatewayOpenApiRewriter rewriter = new GatewayOpenApiRewriter(jsonMapper);

	@Test
	void bearerSchemesAndIdentityHeadersShareOneAccessToken() {
		String spec = """
				{
				  "openapi": "3.0.1",
				  "servers": [{ "url": "http://localhost:54321" }],
				  "security": [{ "bearerAuth": [] }],
				  "paths": {
				    "/api/v1/auth/login": {
				      "post": {
				        "security": [],
				        "parameters": [{ "name": "page", "in": "query", "schema": { "type": "integer" } }]
				      }
				    },
				    "/api/v1/products": {
				      "get": {
				        "security": [{ "bearerAuth": [] }]
				      }
				    },
				    "/api/v1/users/me": {
				      "parameters": [{ "$ref": "#/components/parameters/MemberId" }],
				      "get": {
				        "parameters": [{ "name": "X-Member-Id", "in": "header", "schema": { "type": "string" } }]
				      }
				    }
				  },
				  "components": {
				    "securitySchemes": {
				      "bearerAuth": { "type": "http", "scheme": "bearer", "bearerFormat": "JWT" }
				    },
				    "parameters": {
				      "MemberId": { "name": "X-Member-Id", "in": "header", "schema": { "type": "string" } }
				    }
				  }
				}
				""";

		JsonNode rewritten = jsonMapper.readTree(rewriter.rewrite(spec, "/user-service"));

		assertThat(rewritten.at("/servers/0/url").asString()).isEqualTo("/user-service");
		assertThat(rewritten.at("/security/0/accessToken").isArray()).isTrue();
		assertThat(rewritten.at("/security/0/bearerAuth").isMissingNode()).isTrue();
		assertThat(rewritten.at("/paths/~1api~1v1~1auth~1login/post/security").size()).isZero();
		assertThat(rewritten.at("/paths/~1api~1v1~1products/get/security/0/accessToken").isArray()).isTrue();
		assertThat(rewritten.at("/paths/~1api~1v1~1users~1me/get/security/0/accessToken").isArray()).isTrue();
		assertThat(rewritten.at("/paths/~1api~1v1~1users~1me/parameters").isMissingNode()).isTrue();
		assertThat(rewritten.at("/components/securitySchemes/accessToken/scheme").asString()).isEqualTo("bearer");
		assertThat(rewritten.at("/components/securitySchemes/bearerAuth").isMissingNode()).isTrue();
	}
}
