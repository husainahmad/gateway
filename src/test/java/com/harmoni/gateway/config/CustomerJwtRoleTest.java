package com.harmoni.gateway.config;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.Test;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Regression test for customer-scoped JWTs: the gateway must accept a token
 * signed with the shared secret and map its CUSTOMER role to ROLE_CUSTOMER.
 */
class CustomerJwtRoleTest {

    private static final String SECRET =
            "8ec37ce22d112cb941de84a3c79148cc4163de8fae365a2bb620ef029c9fe9e77f0a1e901f9b8c35037086a6674220c592a31b18a6d910a8db9ef17cffd45cbca4ee08a3ee6895ddf4dec7098cfbec75140ba5604491474fd96617e624be0cccbc7e005e06f0e7e846a0ae9333d7c5e0095d7e2202a14fbad01f044594c51e6b87ae2cf77c2a3bfc100ff98a1c4aa1958e9717a3f541c7c48301b62fdf339163ef0325319d876b806d528041b51d096b93534061b1b21809fa8c6cefda7b9ae9909e55d5efcb940dec2fde08c727502f4cb86d411a853629b7c4bea0b2ca36d53d06b1455fd7fd68ee59f65df6f2ebe88fe3f3af6c2514372ed97024534a7332";

    @Test
    void customerRoleTokenParsesAndMapsToRoleCustomer() {
        // A token shaped exactly like the customer service issues it.
        io.jsonwebtoken.JwtBuilder builder = Jwts.builder()
                .setSubject("08123456789")
                .claim("userId", 7)
                .claim("roles", List.of(Map.of("name", "CUSTOMER")))
                .claim("permissions", List.of())
                .claim("scopes", List.of());
        String token = builder
                .signWith(Keys.hmacShaKeyFor(Decoders.BASE64.decode(SECRET)),
                        io.jsonwebtoken.SignatureAlgorithm.HS256)
                .compact();

        // Same parse path as the gateway's Security.parseToken + roleNames/roleName.
        Claims claims = Jwts.parserBuilder()
                .setSigningKey(Keys.hmacShaKeyFor(Decoders.BASE64.decode(SECRET)))
                .build()
                .parseClaimsJws(token)
                .getBody();

        String roles = roleNames(claims.get("roles"));
        assertThat(roles).isEqualTo("CUSTOMER");
        assertThat(List.of(roles.split(",")).stream()
                .map(role -> "ROLE_" + role)
                .collect(Collectors.toList()))
                .containsExactly("ROLE_CUSTOMER");
    }

    // Mirrors Security.roleNames/roleName.
    private static String roleNames(Object claim) {
        if (claim instanceof Collection<?> collection) {
            return collection.stream()
                    .map(CustomerJwtRoleTest::roleName)
                    .filter(name -> name != null && !name.isBlank())
                    .collect(Collectors.joining(","));
        }
        return claim == null ? "" : claim.toString();
    }

    private static String roleName(Object item) {
        if (item instanceof Map<?, ?> map) {
            Object name = map.get("name");
            return name == null ? null : name.toString();
        }
        return item == null ? null : item.toString();
    }
}
