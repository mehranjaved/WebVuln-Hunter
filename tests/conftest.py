import os

# Explicit test-only credentials; production configuration has no insecure defaults.
os.environ.setdefault('SECRET_KEY','test-only-secret-key-with-more-than-32-characters')
os.environ.setdefault('ADMIN_PASSWORD','ChangeThisImmediately!2026')
