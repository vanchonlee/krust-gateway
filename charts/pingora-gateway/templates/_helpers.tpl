{{/* Resources are named for the component, not the release: the controller
owns cluster-wide RBAC and a GatewayClass, so one install per cluster. */}}
{{- define "pingora-gateway.name" -}}pingora-gateway-controller{{- end }}

{{- define "pingora-gateway.selectorLabels" -}}
app.kubernetes.io/name: pingora-gateway
app.kubernetes.io/component: controller
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "pingora-gateway.labels" -}}
{{ include "pingora-gateway.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end }}

{{- define "pingora-gateway.xdsAddress" -}}
{{ ternary "http" "https" .Values.xds.insecure }}://{{ include "pingora-gateway.name" . }}.{{ .Release.Namespace }}:18000
{{- end }}
