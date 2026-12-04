package com.example.Gateway.config;

import org.springframework.cloud.client.discovery.DiscoveryClient;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Locale;
import java.util.Set;

@Component
class ServiceApiDocsCatalog {

	private static final Set<String> EXCLUDED = Set.of("gateway", "eureka-server", "config-server");

	private final DiscoveryClient discoveryClient;

	ServiceApiDocsCatalog(DiscoveryClient discoveryClient) {
		this.discoveryClient = discoveryClient;
	}

	List<String> serviceIds() {
		return discoveryClient.getServices().stream()
				.map(service -> service.toLowerCase(Locale.ROOT))
				.filter(service -> !EXCLUDED.contains(service))
				.distinct()
				.sorted()
				.toList();
	}
}
