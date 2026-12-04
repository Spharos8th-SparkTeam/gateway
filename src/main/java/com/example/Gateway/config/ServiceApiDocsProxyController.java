package com.example.Gateway.config;

import org.springframework.cloud.client.loadbalancer.LoadBalanced;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import tools.jackson.databind.json.JsonMapper;

import java.util.Locale;

@RestController
public class ServiceApiDocsProxyController {

	private final WebClient webClient;
	private final ServiceApiDocsCatalog catalog;
	private final GatewayOpenApiRewriter openApiRewriter = new GatewayOpenApiRewriter(JsonMapper.builder().build());

	ServiceApiDocsProxyController(
			@LoadBalanced WebClient.Builder loadBalancedWebClientBuilder,
			ServiceApiDocsCatalog catalog) {
		this.webClient = loadBalancedWebClientBuilder.build();
		this.catalog = catalog;
	}

	@GetMapping("/{serviceId}/v3/api-docs")
	public Mono<ResponseEntity<String>> apiDocs(@PathVariable String serviceId) {
		String normalized = serviceId.toLowerCase(Locale.ROOT);
		if (!catalog.serviceIds().contains(normalized)) {
			return Mono.just(ResponseEntity.notFound().build());
		}
		return webClient.get()
				.uri("http://" + normalized + "/v3/api-docs")
				.retrieve()
				.bodyToMono(String.class)
				.map(body -> ResponseEntity.ok()
						.contentType(MediaType.APPLICATION_JSON)
						.body(openApiRewriter.rewrite(body, "/" + normalized)))
				.onErrorResume(exception -> Mono.just(ResponseEntity.status(HttpStatus.BAD_GATEWAY).build()));
	}
}
