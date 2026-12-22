FROM quay.io/keycloak/keycloak:26.8.3@sha256:d4b6ba7b426d96b94d4b47d631d6eaa435c86a4857785491522aec92c51bc222
ENV KC_DB=postgres KC_HEALTH_ENABLED=true
RUN /opt/keycloak/bin/kc.sh build
COPY aegis-realm.json /opt/keycloak/data/import/
# Leaked passwords of 14 characters or more, refused by the realm's password policy
# (docs/security/authentication.md says where the list comes from).
COPY password-blacklists/ /opt/keycloak/data/password-blacklists/
COPY --chmod=555 start.sh /opt/keycloak/bin/aegis-start.sh
USER 1000
# TLS only (start.sh).
ENTRYPOINT ["/opt/keycloak/bin/aegis-start.sh"]
CMD ["start", "--optimized", "--import-realm"]
