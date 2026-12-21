# OpenSearch with its security plugin on: TLS on both ports, no anonymous access,
# a user per client with only the permissions it needs (ADR 0020, G7f).
FROM opensearchproject/opensearch:3.10.1@sha256:e4376b22e50c281676aba06a35eefcb28c6481d956ac751c71f2a4551eb4a108
COPY --chown=1000:1000 opensearch.yml /usr/share/opensearch/config/opensearch.yml
COPY --chown=1000:1000 security/ /usr/share/opensearch/config/opensearch-security/
COPY --chmod=555 start.sh /usr/share/opensearch/aegis-start.sh
USER 1000
ENTRYPOINT ["/usr/share/opensearch/aegis-start.sh"]
CMD ["opensearch"]
