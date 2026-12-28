# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
{{- define "rail.fullname" -}}
{{- default "rail-gateway" .Values.fullnameOverride -}}
{{- end -}}
