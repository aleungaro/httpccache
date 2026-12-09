{{/*
Expand the name of the chart.
*/}}
{{- define "httpccache.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "httpccache.fullname" -}}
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

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "httpccache.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "httpccache.labels" -}}
helm.sh/chart: {{ include "httpccache.chart" . }}
{{ include "httpccache.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels.
*/}}
{{- define "httpccache.selectorLabels" -}}
app.kubernetes.io/name: {{ include "httpccache.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use.
*/}}
{{- define "httpccache.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "httpccache.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Container image reference.
*/}}
{{- define "httpccache.image" -}}
{{- $tag := default .Chart.AppVersion .Values.image.tag -}}
{{- printf "%s:%s" .Values.image.repository $tag -}}
{{- end }}

{{/*
Primary traffic port number derived from service.port or listen address.
*/}}
{{- define "httpccache.containerPort" -}}
{{- $parts := splitList ":" .Values.config.server.listen -}}
{{- last $parts -}}
{{- end }}

{{/*
Admin port number derived from admin.listen.
*/}}
{{- define "httpccache.adminContainerPort" -}}
{{- $parts := splitList ":" .Values.admin.listen -}}
{{- last $parts -}}
{{- end }}
