package com.harmoni.gateway.config;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.web.filter.OncePerRequestFilter;

@Configuration
@EnableConfigurationProperties(JwtProperties.class)
public class Security {

    private final JwtProperties jwtProperties;

    Security(JwtProperties jwtProperties) {
        this.jwtProperties = jwtProperties;
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http,
                                            CorsConfigurationSource corsConfigurationSource,
                                            LoggingFilter loggingFilter,
                                            RateLimitingFilter rateLimitingFilter)
            throws Exception {

        http
                .csrf(csrf -> csrf.disable())
                .cors(cors -> cors.configurationSource(corsConfigurationSource))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/v1/auth/login", "/api/v1/auth/refresh-token").permitAll()
                        // Customer sign-in: phone lookup/create and token exchange are
                        // the login step; the customer service validates the phone and
                        // issues a customer-scoped JWT from there.
                        .requestMatchers("/internal/v1/customer-token/**").permitAll()
                        // ai-order searches with GET /api/v1/customers?search=<phone>
                        .requestMatchers(HttpMethod.GET, "/api/v1/customers").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/v1/customers").permitAll()
                        .requestMatchers("/actuator/health", "/actuator/info").permitAll()
                        // The servlet container dispatches here when a route's downstream call
                        // fails. Without this, an unreachable service turns into a 403 (the
                        // error dispatch is itself denied) and clients read it as a revoked
                        // session instead of a backend outage.
                        .requestMatchers("/error").permitAll()
                        .anyRequest().authenticated()
                )
                .addFilterBefore(loggingFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterBefore(rateLimitingFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterBefore(new OncePerRequestFilter() {
                    @Override
                    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
                        // Extract JWT token from the request header
                        String authToken = request.getHeader("Authorization");

                        if (authToken == null || !authToken.startsWith("Bearer ")) {
                            filterChain.doFilter(request, response);
                            return;
                        }

                        // Only token parsing belongs to the 401 path. The downstream
                        // dispatch must run outside this try: catching the route's
                        // ResourceAccessException here would report an unreachable
                        // backend as "Invalid token", and clients would read that as a
                        // revoked session instead of a service outage.
                        Claims claims;
                        try {
                            claims = parseToken(authToken.substring(7)); // Remove "Bearer " prefix
                        } catch (Exception e) {
                            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Invalid token");
                            return;
                        }

                        String username = claims.getSubject();
                        String roles = roleNames(claims.get("roles"));
                        String permissions = csv(claims.get("permissions"));
                        String scopes = scopes(claims.get("scopes"));

                        Object userIdClaim = claims.get("userId");
                        String userId = userIdClaim == null ? "" : userIdClaim.toString();

                        List<SimpleGrantedAuthority> authorities = new ArrayList<>();
                        split(roles).forEach(role ->
                                authorities.add(new SimpleGrantedAuthority("ROLE_" + role)));
                        split(permissions).forEach(permission ->
                                authorities.add(new SimpleGrantedAuthority(permission)));
                        SecurityContextHolder.getContext().setAuthentication(
                                new UsernamePasswordAuthenticationToken(username, null, authorities));

                        filterChain.doFilter(new HeaderAddingRequestWrapper(request,
                                "X-Username", username,
                                "X-User-Id", userId,
                                "X-Roles", roles,
                                "X-Permissions", permissions,
                                "X-Scopes", scopes), response);
                    }

                            private String roleNames(Object claim) {
                                if (claim instanceof Collection<?> collection) {
                                    return collection.stream()
                                            .map(this::roleName)
                                            .filter(name -> name != null && !name.isBlank())
                                            .collect(Collectors.joining(","));
                                }
                                return claim == null ? "" : claim.toString();
                            }

                            private String roleName(Object item) {
                                if (item instanceof Map<?, ?> map) {
                                    Object name = map.get("name");
                                    return name == null ? null : name.toString();
                                }
                                return item == null ? null : item.toString();
                            }

                            private String scopes(Object claim) {
                                if (claim instanceof Collection<?> collection) {
                                    return collection.stream()
                                            .map(this::scope)
                                            .filter(scope -> scope != null && !scope.isBlank())
                                            .collect(Collectors.joining(","));
                                }
                                return "";
                            }

                            private String scope(Object item) {
                                if (item instanceof Map<?, ?> map) {
                                    Object type = map.get("scopeType");
                                    Object id = map.get("scopeId");
                                    if (type != null && id != null) {
                                        return type + ":" + id;
                                    }
                                }
                                return null;
                            }

                            private String csv(Object claim) {
                                if (claim instanceof Collection<?> collection) {
                                    return collection.stream()
                                            .map(String::valueOf)
                                            .collect(Collectors.joining(","));
                                }
                                return claim == null ? "" : claim.toString();
                            }

                            private List<String> split(String csv) {
                                if (csv == null || csv.isBlank()) {
                                    return List.of();
                                }
                                return java.util.Arrays.stream(csv.split(","))
                                        .map(String::trim)
                                        .filter(value -> !value.isEmpty())
                                        .toList();
                            }

                            private Claims parseToken(String token) {
                        return Jwts.parserBuilder()
                                .setSigningKey(Keys.hmacShaKeyFor(Decoders.BASE64.decode(jwtProperties.secret())))
                                .build()
                                .parseClaimsJws(token)
                                .getBody();
                    }
                }, UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    static final class HeaderAddingRequestWrapper extends HttpServletRequestWrapper {

        private final Map<String, String> headersToAdd;

        HeaderAddingRequestWrapper(HttpServletRequest request, String... headerKeyValues) {
            super(request);
            if (headerKeyValues.length % 2 != 0) {
                throw new IllegalArgumentException("headerKeyValues must contain key/value pairs");
            }
            this.headersToAdd = new LinkedHashMap<>();
            for (int i = 0; i < headerKeyValues.length; i += 2) {
                headersToAdd.put(headerKeyValues[i], headerKeyValues[i + 1]);
            }
        }

        @Override
        public String getHeader(String name) {
            String value = headersToAdd.get(name);
            return value != null ? value : super.getHeader(name);
        }

        @Override
        public Enumeration<String> getHeaders(String name) {
            if (headersToAdd.containsKey(name)) {
                return Collections.enumeration(Collections.singletonList(headersToAdd.get(name)));
            }
            return super.getHeaders(name);
        }

        @Override
        public Enumeration<String> getHeaderNames() {
            Set<String> names = new LinkedHashSet<>(Collections.list(super.getHeaderNames()));
            names.addAll(headersToAdd.keySet());
            return Collections.enumeration(names);
        }
    }

    @Bean
    CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration config = new CorsConfiguration();
        // Permissive defaults — tighten allowed origins per environment before production.
        config.setAllowedOriginPatterns(List.of("*"));
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of("*"));
        config.setExposedHeaders(List.of("X-Username", "X-User-Id", "X-Roles", "X-Permissions", "X-Scopes"));
        config.setAllowCredentials(true);
        config.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }
}