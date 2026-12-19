{{/*
Expand the name of the chart.
*/}}
{{- define "eso-sops-provider.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "eso-sops-provider.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "eso-sops-provider.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "eso-sops-provider.labels" -}}
helm.sh/chart: {{ include "eso-sops-provider.chart" . }}
{{ include "eso-sops-provider.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "eso-sops-provider.selectorLabels" -}}
app.kubernetes.io/name: {{ include "eso-sops-provider.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
control-plane: controller-manager
{{- end }}

{{- define "eso-sops-provider.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "eso-sops-provider.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "eso-sops-provider.secretsNamespace" -}}
{{- if .Values.secretsNamespace }}
{{- .Values.secretsNamespace }}
{{- else }}
{{- .Release.Namespace }}
{{- end }}
{{- end }}