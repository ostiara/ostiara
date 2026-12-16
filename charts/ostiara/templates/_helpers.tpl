{{- define "ostiara.labels" -}}
app.kubernetes.io/name: ostiara
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "ostiara.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}
{{- end -}}

{{- define "ostiara.brokerUser" -}}
system:serviceaccount:{{ .Release.Namespace }}:ostiara-broker
{{- end -}}

{{- define "ostiara.tlsSecret" -}}
{{- if eq .Values.tls.mode "secret" -}}{{ required "tls.secretName is required with tls.mode=secret" .Values.tls.secretName }}{{- else -}}ostiara-broker-tls{{- end -}}
{{- end -}}

{{- define "ostiara.dnsNames" -}}
{{- $ns := .Release.Namespace -}}
{{- $names := list "ostiara-broker" (printf "ostiara-broker.%s" $ns) (printf "ostiara-broker.%s.svc" $ns) (printf "ostiara-broker.%s.svc.cluster.local" $ns) "localhost" -}}
{{- concat $names .Values.tls.extraDNSNames | toJson -}}
{{- end -}}

{{/* Values added after 0.1 get defaults here too: helm upgrade --reuse-values doesn't add them. */}}
{{- define "ostiara.replicas" -}}{{ int (default 2 .Values.replicas) }}{{- end -}}
{{- define "ostiara.drainSeconds" -}}{{ int (default 300 .Values.drainSeconds) }}{{- end -}}
{{- define "ostiara.retention" -}}{{ (.Values.sessions | default dict).retention | default "168h" }}{{- end -}}

{{- define "ostiara.peers" -}}
{{- $out := list -}}
{{- range $i := until (int (include "ostiara.replicas" .)) -}}
{{- $out = append $out (printf "ostiara-broker-%d=ostiara-broker-%d.ostiara-broker-pods.%s.svc:8080" $i $i $.Release.Namespace) -}}
{{- end -}}
{{- join "," $out -}}
{{- end -}}
