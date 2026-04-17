.PHONY: help bootstrap doctor run-demo run-file run-api incidents install-timer

help:
	@./scripts/cti-helper.sh help

bootstrap:
	@./scripts/cti-helper.sh bootstrap

doctor:
	@./scripts/cti-helper.sh doctor

run-demo:
	@./scripts/cti-helper.sh run-demo

run-file:
	@./scripts/cti-helper.sh run-file

run-api:
	@./scripts/cti-helper.sh run-api

incidents:
	@./scripts/cti-helper.sh incidents

install-timer:
	@./scripts/cti-helper.sh install-timer
