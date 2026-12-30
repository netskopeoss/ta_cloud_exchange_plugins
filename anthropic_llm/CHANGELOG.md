# 1.2.0 (Required minimum CE version for this is 7.0.0)

## Added
- Added support for Claude Opus 5.5 and Claude Sonnet 5.5. The default model is now Claude Sonnet 5.5.
- Validation now rejects a model that Anthropic has retired and names the supported models to select instead.

## Fixed
- The Anthropic API calls made at runtime now use the Cloud Exchange proxy setting, the same as validation does. Previously validation could succeed behind a proxy while real LLM calls failed.

## Removed
- Removed Claude Opus 5 and Claude Opus 4.8 models.

# 1.1.0 (Required minimum CE version for this is 7.0.0)

## Added
- Added model pricing hook.

# 1.0.0 (Required minimum CE version for this is 7.0.0)

## Added
- Initial release 
    - Supported models: Claude Opus 5, Opus 4.8, and Sonnet 5.
