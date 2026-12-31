{{/*
Expand the name of the chart.
*/}}
{{- define "hallow.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
Preserves "{{ .Release.Name }}-hallow" with default values for backwards-compatible upgrades.
*/}}
{{- define "hallow.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "hallow.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Worker selector labels (kept strictly backwards-compatible with immutable Deployment selectors).
*/}}
{{- define "hallow.selectorLabels" -}}
app.kubernetes.io/name: {{ include "hallow.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Common worker labels.
*/}}
{{- define "hallow.labels" -}}
helm.sh/chart: {{ include "hallow.chart" . }}
{{ include "hallow.selectorLabels" . }}
app.kubernetes.io/component: worker
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Fully qualified Leader resource name ("{{ .Release.Name }}-hallow-leader" by default).
*/}}
{{- define "hallow.leaderFullname" -}}
{{- printf "%s-leader" (include "hallow.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Leader selector labels (distinct app.kubernetes.io/name so worker Service never routes to Leader pods).
*/}}
{{- define "hallow.leaderSelectorLabels" -}}
app.kubernetes.io/name: {{ include "hallow.name" . }}-leader
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Common Leader labels.
*/}}
{{- define "hallow.leaderLabels" -}}
helm.sh/chart: {{ include "hallow.chart" . }}
{{ include "hallow.leaderSelectorLabels" . }}
app.kubernetes.io/component: leader
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
ServiceAccount name to use for Hallow worker pods.
*/}}
{{- define "hallow.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "hallow.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Secret with the leader's keys: your own, or the one that this chart makes.
*/}}
{{- define "hallow.leaderSecret" -}}
{{- .Values.leader.existingSecret | default (include "hallow.leaderFullname" .) -}}
{{- end }}

{{/*
Name of the entry in that Secret that holds the key of the machines.
*/}}
{{- define "hallow.machineKeyKey" -}}
{{- if .Values.leader.existingSecret -}}
{{- .Values.leader.machineKeyKey | default .Values.leader.adminTokenKey -}}
{{- else -}}
machine-key
{{- end -}}
{{- end }}

{{/*
Resolved Fleet Leader URL for worker [control_plane] attachment.
*/}}
{{- define "hallow.leaderUrl" -}}
{{- if .Values.worker.controlPlane.leaderUrl -}}
{{- .Values.worker.controlPlane.leaderUrl -}}
{{- else -}}
{{- $scheme := ternary "https" "http" .Values.leader.tls.enabled -}}
{{- printf "%s://%s:%v" $scheme (include "hallow.leaderFullname" .) .Values.leader.service.port -}}
{{- end -}}
{{- end }}

{{/*
Extra container ports for enabled multi-protocol sources.
*/}}
{{- define "hallow.workerContainerExtraPorts" -}}
{{- $ep := .Values.service.extraPorts -}}
{{- if $ep.syslog.enabled }}
{{- if gt (int $ep.syslog.udpPort) 0 }}
- name: syslog-udp
  containerPort: {{ $ep.syslog.udpPort }}
  protocol: UDP
{{- end }}
{{- if gt (int $ep.syslog.tcpPort) 0 }}
- name: syslog-tcp
  containerPort: {{ $ep.syslog.tcpPort }}
  protocol: TCP
{{- end }}
{{- end }}
{{- if $ep.httpIntake.enabled }}
- name: http-intake
  containerPort: {{ $ep.httpIntake.port }}
  protocol: TCP
{{- end }}
{{- if $ep.beats.enabled }}
- name: beats
  containerPort: {{ $ep.beats.port }}
  protocol: TCP
{{- end }}
{{- if $ep.statsd.enabled }}
- name: statsd
  containerPort: {{ $ep.statsd.port }}
  protocol: UDP
{{- end }}
{{- if $ep.fluent.enabled }}
- name: fluent
  containerPort: {{ $ep.fluent.port }}
  protocol: TCP
{{- end }}
{{- if $ep.splunkS2s.enabled }}
- name: splunk-s2s
  containerPort: {{ $ep.splunkS2s.port }}
  protocol: TCP
{{- end }}
{{- if $ep.netflow.enabled }}
- name: netflow
  containerPort: {{ $ep.netflow.port }}
  protocol: UDP
{{- end }}
{{- end }}

{{/*
Extra Service ports for enabled multi-protocol sources.
*/}}
{{- define "hallow.workerServiceExtraPorts" -}}
{{- $ep := .Values.service.extraPorts -}}
{{- if $ep.syslog.enabled }}
{{- if gt (int $ep.syslog.udpPort) 0 }}
- name: syslog-udp
  port: {{ $ep.syslog.udpPort }}
  targetPort: syslog-udp
  protocol: UDP
{{- end }}
{{- if gt (int $ep.syslog.tcpPort) 0 }}
- name: syslog-tcp
  port: {{ $ep.syslog.tcpPort }}
  targetPort: syslog-tcp
  protocol: TCP
{{- end }}
{{- end }}
{{- if $ep.httpIntake.enabled }}
- name: http-intake
  port: {{ $ep.httpIntake.port }}
  targetPort: http-intake
  protocol: TCP
{{- end }}
{{- if $ep.beats.enabled }}
- name: beats
  port: {{ $ep.beats.port }}
  targetPort: beats
  protocol: TCP
{{- end }}
{{- if $ep.statsd.enabled }}
- name: statsd
  port: {{ $ep.statsd.port }}
  targetPort: statsd
  protocol: UDP
{{- end }}
{{- if $ep.fluent.enabled }}
- name: fluent
  port: {{ $ep.fluent.port }}
  targetPort: fluent
  protocol: TCP
{{- end }}
{{- if $ep.splunkS2s.enabled }}
- name: splunk-s2s
  port: {{ $ep.splunkS2s.port }}
  targetPort: splunk-s2s
  protocol: TCP
{{- end }}
{{- if $ep.netflow.enabled }}
- name: netflow
  port: {{ $ep.netflow.port }}
  targetPort: netflow
  protocol: UDP
{{- end }}
{{- end }}

{{/*
Worker environment variables for optional Fleet Control Plane attachment plus extraEnv.
*/}}
{{- define "hallow.workerEnv" -}}
{{- $cpActive := or .Values.leader.enabled .Values.worker.controlPlane.enabled -}}
{{- $secretName := "" -}}
{{- $authKey := "" -}}
{{- $signingKey := "" -}}
{{- if .Values.worker.authTokenSecret -}}
{{- $secretName = .Values.worker.authTokenSecret -}}
{{- $authKey = .Values.worker.authTokenKey -}}
{{- $signingKey = .Values.worker.signingSecretKey -}}
{{- else if or .Values.leader.enabled (and $cpActive .Values.leader.existingSecret) -}}
{{- $secretName = include "hallow.leaderSecret" . -}}
{{- $authKey = include "hallow.machineKeyKey" . -}}
{{- $signingKey = .Values.leader.signingSecretKey -}}
{{- end -}}
{{- if eq .Values.worker.mode "daemonset" }}
- name: NODE_NAME
  valueFrom:
    fieldRef:
      fieldPath: spec.nodeName
{{- end }}
{{- if and $cpActive (eq .Values.worker.mode "daemonset") (not .Values.worker.controlPlane.workerId) }}
- name: HALLOW_WORKER_ID
  valueFrom:
    fieldRef:
      fieldPath: spec.nodeName
{{- end }}
{{- if $secretName }}
{{- if $authKey }}
- name: HALLOW_LEADER_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ $secretName | quote }}
      key: {{ $authKey | quote }}
      optional: true
{{- end }}
{{- if $signingKey }}
- name: HALLOW_BUNDLE_SIGNING_SECRET
  valueFrom:
    secretKeyRef:
      name: {{ $secretName | quote }}
      key: {{ $signingKey | quote }}
      optional: true
{{- end }}
{{- end }}
{{- with .Values.worker.extraEnv }}
{{- toYaml . | nindent 0 }}
{{- end }}
{{- end }}

{{/*
A value in the language of Kubernetes policies (CEL), where the members of a list or a map must be of
one type unless each is `dyn`.
*/}}
{{- define "hallow.cel" -}}
{{- if kindIs "map" . -}}
{ {{- range $name, $value := . }}{{ $name | toJson }}: dyn({{ include "hallow.cel" $value }}), {{ end -}} }
{{- else if kindIs "slice" . -}}
[ {{- range . }}dyn({{ include "hallow.cel" . }}), {{ end -}} ]
{{- else -}}
{{ . | toJson }}
{{- end -}}
{{- end }}

{{/*
Where Hallow keeps what has to survive a restart: the disk buffers of the destinations and the logs
that wait for the archive. The root file system is read-only.
*/}}
{{- define "hallow.hasSpool" -}}
{{- if and .Values.config.coldTap.enabled (.Values.config.coldTap.spool).enabled }}true{{ end -}}
{{- end -}}

{{- define "hallow.archiveOnNode" -}}
{{- if and (include "hallow.hasSpool" .) .Values.config.coldTap.spool.hostPath }}true{{ end -}}
{{- end -}}

{{- define "hallow.stateMounts" -}}
{{- $own := list -}}
{{- range .Values.worker.extraVolumeMounts }}{{ $own = append $own (trimSuffix "/" .mountPath) }}{{ end -}}
{{- if not (has "/var/lib/hallow" $own) }}
- name: state
  mountPath: /var/lib/hallow
{{- end }}
{{- if include "hallow.archiveOnNode" . }}
- name: archive-spool
  mountPath: /var/lib/hallow/archive
{{- end }}
{{- end -}}

{{- define "hallow.stateVolumes" -}}
- name: state
  {{- with .Values.worker.state.hostPath }}
  hostPath:
    path: {{ . | quote }}
    type: DirectoryOrCreate
  {{- else }}
  emptyDir: {}
  {{- end }}
{{- if include "hallow.archiveOnNode" . }}
- name: archive-spool
  hostPath:
    path: {{ .Values.config.coldTap.spool.hostPath | quote }}
    type: DirectoryOrCreate
{{- end }}
{{- end -}}
