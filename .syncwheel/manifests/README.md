# Repository governance

The shared `../manifest.json` is versioned and uses `git-tracked` tracking.
Its `ai-managed` authority permits source delivery with independent review and
green CI. Runtime changes require separate authorization; destructive history
rewrites remain denied. Forge rules and required checks remain binding.

Personal `*.local.json` manifests and `profile.local.json` stay ignored and
untracked. They may retain or narrow the shared authority, never widen it.
Governance changes use separate administrative PRs excluded from product stacks.
