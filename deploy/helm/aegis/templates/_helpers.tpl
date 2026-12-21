{{/* The image of a container, by digest. */}}
{{- define "aegis.image" -}}
{{- $ref := index .root.Values.images .name -}}
{{- if not $ref -}}{{- fail (printf "images.%s is not set: deploy with dev.py kube-deploy" .name) -}}{{- end -}}
{{- if not (contains "@sha256:" $ref) -}}{{- fail (printf "images.%s is not a digest: %s" .name $ref) -}}{{- end -}}
{{- $ref -}}
{{- end -}}

{{- define "aegis.labels" -}}
app.kubernetes.io/name: {{ .name }}
app.kubernetes.io/part-of: aegis
app.kubernetes.io/instance: {{ .root.Release.Name }}
{{- end -}}

{{/* One label per Compose network: pods that share one may talk (networkpolicy.yaml). */}}
{{- define "aegis.networks" -}}
{{- range .networks }}
net.aegis.io/{{ . }}: "true"
{{- end }}
{{- end -}}

{{- define "aegis.wanted" -}}
{{- if or .root.Values.lab (not (has .name (list "issuer" "bank-a-customer" "bank-a-admin" "bank-b-customer" "bank-b-admin"))) -}}yes{{- end -}}
{{- end -}}
