{{- define "easytier-operator.name" -}}
easytier-operator
{{- end -}}

{{- define "easytier-operator.fullname" -}}
{{ .Release.Name }}
{{- end -}}

{{- define "easytier-operator.authSecretName" -}}
{{- if .Values.auth.existingSecret -}}
{{ .Values.auth.existingSecret }}
{{- else -}}
easytier-network-auth
{{- end -}}
{{- end -}}

{{- define "easytier-operator.proxyImage" -}}
{{- if .Values.proxyConfig.image -}}
{{ .Values.proxyConfig.image }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag }}
{{- end -}}
{{- end -}}
