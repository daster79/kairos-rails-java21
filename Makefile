# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Rails Contributors

.PHONY: verify test java jar python clean

BUILD_DIR := build
JAVA_CLASSES := $(BUILD_DIR)/java-classes

verify:
	bash scripts/verify_all.sh

test: verify

jar:
	bash scripts/build-jar.sh

java:
	@set -eu; \
	if [ -n "$${JAVA_HOME:-}" ] && [ -x "$$JAVA_HOME/bin/javac" ]; then \
	  JAVAC="$$JAVA_HOME/bin/javac"; JAVA="$$JAVA_HOME/bin/java"; \
	elif [ -x "/opt/homebrew/opt/openjdk@21/bin/javac" ]; then \
	  JAVAC="/opt/homebrew/opt/openjdk@21/bin/javac"; JAVA="/opt/homebrew/opt/openjdk@21/bin/java"; \
	else \
	  JAVAC="javac"; JAVA="java"; \
	fi; \
	mkdir -p "$(JAVA_CLASSES)"; \
	"$$JAVAC" --release 21 -Xlint:all -Werror -d "$(JAVA_CLASSES)" \
	  java21/src/main/java/org/kairos/rails/KairosR4Engine.java \
	  java21/src/main/java/org/kairos/rails/HardenedNdjsonSidecar.java \
	  java21/src/main/java/org/kairos/rails/KairosR4TestSuite.java \
	  java21/src/main/java/org/kairos/rails/HardenedNdjsonSidecarTest.java; \
	"$$JAVA" -cp "$(JAVA_CLASSES)" org.kairos.rails.KairosR4TestSuite --bench; \
	"$$JAVA" -cp "$(JAVA_CLASSES)" org.kairos.rails.HardenedNdjsonSidecarTest

python:
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s conformance/python -v
	PYTHONDONTWRITEBYTECODE=1 python3 conformance/python/emit_conformance.py

clean:
	rm -rf "$(BUILD_DIR)" out dist target jre-mini conformance/python/__pycache__
	find conformance/python -maxdepth 2 -name '*.py[cod]' -delete 2>/dev/null || true
