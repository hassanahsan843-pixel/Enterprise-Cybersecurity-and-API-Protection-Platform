{{/* A pod for one entry of values-services.yaml: hardened for the restricted Pod Security level. */}}
{{- define "aegis.pod" -}}
{{- $root := .root -}}{{- $name := .name -}}{{- $s := .s -}}
metadata:
  {{- with .podName }}
  name: {{ . }}
  {{- end }}
  labels:
    {{- include "aegis.labels" (dict "root" $root "name" $name) | nindent 4 }}
    {{- include "aegis.networks" $s | nindent 4 }}
  annotations:
    {{- range $k, $v := .annotations }}
    {{ $k }}: {{ $v | quote }}
    {{- end }}
    {{- if eq $name "edge" }}
    checksum/envoy: {{ $root.Files.Get "files/envoy.yaml" | sha256sum }}
    {{- end }}
spec:
  automountServiceAccountToken: false
  enableServiceLinks: false
  {{- if hasKey .  "restart" }}
  restartPolicy: {{ .restart }}
  {{- end }}
  {{- if eq $name "edge" }}
  terminationGracePeriodSeconds: 25
  {{- end }}
  nodeSelector: { aegis.io/pool: {{ $s.pool }} }
  {{- if eq $s.pool "backends" }}
  tolerations: [{ key: aegis.io/pool, operator: Equal, value: backends, effect: NoSchedule }]
  {{- end }}
  securityContext:
    runAsNonRoot: true
    fsGroup: {{ (index $s.containers 0).user }}
    fsGroupChangePolicy: OnRootMismatch
    seccompProfile: { type: RuntimeDefault }
  containers:
  {{- range $c := $s.containers }}
    - name: {{ $c.name }}
      image: {{ include "aegis.image" (dict "root" $root "name" $c.image) }}
      {{- with $c.command }}
      command: {{ toJson . }}
      {{- end }}
      {{- with ($.args | default $c.args) }}
      args: {{ toJson . }}
      {{- end }}
      env:
        # First, so that values may refer to it as $(AEGIS_BACKEND_NETWORK).
        - { name: AEGIS_BACKEND_NETWORK, value: {{ $root.Values.backendNetwork | quote }} }
        {{- range $c.env }}
        {{- if .secret }}
        - name: {{ .name }}
          valueFrom: { secretKeyRef: { name: {{ $root.Values.secret }}, key: {{ .secret }} } }
        {{- else }}
        - { name: {{ .name }}, value: {{ .value | quote }} }
        {{- end }}
        {{- end }}
      {{- with $c.ports }}
      ports:
        {{- range $port, $number := . }}
        - { name: {{ $port | trunc 15 }}, containerPort: {{ $number }} }
        {{- end }}
      {{- end }}
      securityContext:
        runAsUser: {{ $c.user }}
        runAsGroup: {{ $c.user }}
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: {{ $c.readOnly }}
        capabilities: { drop: [ALL] }
      resources:
        requests: { cpu: {{ $c.resources.cpu }}, memory: {{ $c.resources.memory }} }
        limits: { cpu: "1", memory: {{ $c.resources.memory }} }
      {{- if and $c.probe (ne $s.kind "Job") (ne $s.kind "Test") }}
      readinessProbe:
        {{- include "aegis.probe" $c.probe | nindent 8 }}
        periodSeconds: 3
        timeoutSeconds: 3
        failureThreshold: 2
      {{- with $c.ports }}
      livenessProbe:
        # Alive is not ready: a pod whose dependencies are down stays, and says so.
        tcpSocket: { port: {{ first (values .) }} }
        initialDelaySeconds: 30
        periodSeconds: 10
        failureThreshold: 12
      {{- end }}
      {{- end }}
      {{- if has $c.name (list "envoy" "gateway") }}
      lifecycle:
        # Keep answering while the endpoint is removed everywhere, then drain.
        preStop: { sleep: { seconds: 5 } }
      {{- end }}
      {{- with $c.mounts }}
      volumeMounts:
        {{- range . }}
        - { name: {{ .name }}, mountPath: {{ .path }} }
        {{- end }}
      {{- end }}
  {{- end }}
  {{- $volumes := list }}
  {{- range $v, $spec := $s.volumes }}{{- if not $spec.claim }}{{- $volumes = append $volumes $v }}{{- end }}{{- end }}
  {{- if or $volumes (eq $name "edge") }}
  volumes:
    {{- range $volumes }}
    - { name: {{ . }}, emptyDir: { sizeLimit: 256Mi } }
    {{- end }}
    {{- if eq $name "edge" }}
    - { name: envoy-config, configMap: { name: envoy } }
    {{- end }}
  {{- end }}
{{- end -}}

{{- define "aegis.probe" -}}
{{- if .exec }}
exec: { command: {{ toJson .exec }} }
{{- else if .http }}
httpGet: { path: {{ .http }}, port: {{ .port }} }
{{- else if .grpc }}
grpc: { port: {{ .grpc }} }
{{- else }}
tcpSocket: { port: {{ .tcp }} }
{{- end }}
{{- end -}}
