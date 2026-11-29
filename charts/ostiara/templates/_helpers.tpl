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
