{{/*
Common labels applied to all resources.
*/}}
{{- define "kaketsugi.labels" -}}
app.kubernetes.io/name: kaketsugi
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}

{{/*
Selector labels for a specific component.
*/}}
{{- define "kaketsugi.selectorLabels" -}}
app.kubernetes.io/name: kaketsugi
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/*
Full name with release prefix.
*/}}
{{- define "kaketsugi.fullname" -}}
{{- printf "%s-kaketsugi" .Release.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Secret volume mount for a component. Reads from the component's secret
configuration and mounts each secret as a volume.
The secret backend is pluggable via values: currently supports "kubernetes"
(native Kubernetes Secrets). To add Vault, sealed-secrets, or external-secrets,
extend this template.
*/}}
{{- define "kaketsugi.secretVolumes" -}}
{{- range .secrets }}
- name: {{ .name }}
  {{- if eq (default "kubernetes" $.secretBackend) "kubernetes" }}
  secret:
    secretName: {{ .secretName }}
  {{- end }}
{{- end }}
{{- end }}

{{- define "kaketsugi.secretVolumeMounts" -}}
{{- range .secrets }}
- name: {{ .name }}
  mountPath: {{ .mountPath }}
  readOnly: true
{{- end }}
{{- end }}
