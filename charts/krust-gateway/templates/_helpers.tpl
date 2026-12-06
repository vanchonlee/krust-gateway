{{/* Resources are named for the component, not the release: the controller
owns cluster-wide RBAC and a GatewayClass, so one install per cluster. */}}
{{- define "krust-gateway.name" -}}krust-gateway-controller{{- end }}

{{- define "krust-gateway.selectorLabels" -}}
app.kubernetes.io/name: krust-gateway
app.kubernetes.io/component: controller
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "krust-gateway.labels" -}}
{{ include "krust-gateway.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end }}

{{- define "krust-gateway.xdsAddress" -}}
{{ ternary "http" "https" .Values.xds.insecure }}://{{ include "krust-gateway.name" . }}.{{ .Release.Namespace }}:18000
{{- end }}
