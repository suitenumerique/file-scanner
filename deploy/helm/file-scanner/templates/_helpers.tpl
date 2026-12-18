{{/* Chart name, release-scoped resource name, labels. */}}
{{- define "file-scanner.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "file-scanner.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "file-scanner.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "file-scanner.labels" -}}
helm.sh/chart: {{ include "file-scanner.chart" . }}
app.kubernetes.io/name: {{ include "file-scanner.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Values.image.tag | default .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* Selector labels for one component: app, worker, clamav, redis. */}}
{{- define "file-scanner.selectorLabels" -}}
app.kubernetes.io/name: {{ include "file-scanner.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "file-scanner.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "file-scanner.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "file-scanner.image" -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}

{{- define "file-scanner.secretName" -}}
{{- if .Values.secrets.existingSecret -}}
{{- .Values.secrets.existingSecret -}}
{{- else -}}
{{- include "file-scanner.fullname" . -}}
{{- end -}}
{{- end -}}

{{/* The Secret and key holding the bundled redis password. */}}
{{- define "file-scanner.redisSecretName" -}}
{{- .Values.redis.auth.existingSecret | default (printf "%s-redis" (include "file-scanner.fullname" .)) -}}
{{- end -}}

{{- define "file-scanner.redisSecretKey" -}}
{{- if .Values.redis.auth.existingSecret -}}
{{- required "redis.auth.existingSecretKey must name the key of redis.auth.existingSecret" .Values.redis.auth.existingSecretKey -}}
{{- else -}}
redis-password
{{- end -}}
{{- end -}}

{{/* The password of the generated redis Secret, resolved once per render:
   the Secret and the checksum/redis-secret annotations include it several
   times, and each randAlphaNum call gives a new value. */}}
{{- define "file-scanner.redisPassword" -}}
{{- $auth := .Values.redis.auth -}}
{{- if not (hasKey $auth "resolvedPassword") -}}
{{- $value := $auth.password -}}
{{- if $value -}}
{{- if not (regexMatch "^[A-Za-z0-9._~-]+$" $value) -}}
{{- fail "redis.auth.password: use letters, digits and ._~- only" -}}
{{- end -}}
{{- else -}}
{{- $key := include "file-scanner.redisSecretKey" . -}}
{{- $current := lookup "v1" "Secret" .Release.Namespace (include "file-scanner.redisSecretName" .) -}}
{{- if and $current (hasKey (default dict $current.data) $key) -}}
{{- $value = index $current.data $key | b64dec -}}
{{- else -}}
{{- $value = randAlphaNum 32 -}}
{{- end -}}
{{- end -}}
{{- $_ := set $auth "resolvedPassword" $value -}}
{{- end -}}
{{- $auth.resolvedPassword -}}
{{- end -}}

{{/* Changes only with the password: the Secret manifest also holds labels
   that change at each release, and a redis restart drops the queue. With an
   existing Secret, the chart cannot see the password. */}}
{{- define "file-scanner.redisChecksum" -}}
{{- if not .Values.redis.enabled -}}
{{- "no bundled redis" | sha256sum -}}
{{- else if .Values.redis.auth.existingSecret -}}
{{- printf "%s/%s" (include "file-scanner.redisSecretName" .) (include "file-scanner.redisSecretKey" .) | sha256sum -}}
{{- else -}}
{{- include "file-scanner.redisPassword" . | sha256sum -}}
{{- end -}}
{{- end -}}

{{- define "file-scanner.redisPasswordEnv" -}}
- name: REDIS_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "file-scanner.redisSecretName" . }}
      key: {{ include "file-scanner.redisSecretKey" . }}
{{- end -}}

{{/* clamd address the app and worker talk to. */}}
{{- define "file-scanner.clamavHosts" -}}
{{- if .Values.config.CLAMAV_HOSTS -}}
{{- .Values.config.CLAMAV_HOSTS -}}
{{- else if .Values.clamav.enabled -}}
{{- printf "%s-clamav:%d" (include "file-scanner.fullname" .) (int .Values.clamav.port) -}}
{{- end -}}
{{- end -}}

{{/* exav address the app and worker talk to (empty: no exav). */}}
{{- define "file-scanner.exavHosts" -}}
{{- if .Values.config.EXAV_HOSTS -}}
{{- .Values.config.EXAV_HOSTS -}}
{{- else if .Values.exav.enabled -}}
{{- printf "%s-exav:%d" (include "file-scanner.fullname" .) (int .Values.exav.port) -}}
{{- end -}}
{{- end -}}

{{/* Environment shared by the app and the worker. */}}
{{- define "file-scanner.env" -}}
- name: PORT
  value: {{ .Values.app.port | quote }}
- name: CLAMAV_HOSTS
  value: {{ include "file-scanner.clamavHosts" . | quote }}
{{- with (include "file-scanner.exavHosts" .) }}
- name: EXAV_HOSTS
  value: {{ . | quote }}
{{- end }}
{{- if .Values.redis.enabled }}
{{ include "file-scanner.redisPasswordEnv" . }}
{{- /* Kubernetes expands $(REDIS_PASSWORD), defined above. */}}
- name: WORKER_BROKER_URL
  value: {{ printf "redis://:$(REDIS_PASSWORD)@%s-redis:6379/0" (include "file-scanner.fullname" .) | quote }}
{{- end }}
{{- range .Values.extraEnv }}
- {{ toYaml . | nindent 2 | trim }}
{{- end }}
{{- end -}}

{{- define "file-scanner.envFrom" -}}
- configMapRef:
    name: {{ include "file-scanner.fullname" . }}
{{- /* The chart's own Secret only exists when an inline value is set, so it
     is optional; a named existingSecret must exist or the pod stays Pending
     rather than start with no signing key. */}}
- secretRef:
    name: {{ include "file-scanner.secretName" . }}
    optional: {{ not .Values.secrets.existingSecret }}
{{- end -}}
