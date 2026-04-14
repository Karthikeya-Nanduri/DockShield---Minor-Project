# 1. Flag MEDIUM latest tag
FROM ubuntu:latest

# 2. Flag HIGH end of life
FROM python:2.7

# 3. Must not flag (pinned version)
FROM node:16 AS builder

# 4. Must not flag
FROM ubuntu:20.04

# 5. Must not flag
FROM scratch

# Avoid implicit root warning
USER nonroot
