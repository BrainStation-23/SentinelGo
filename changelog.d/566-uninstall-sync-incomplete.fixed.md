- Uninstall protection: a sync answer without `enabled`, or with only one of
  `salt` and `token_hash`, is refused and the stored protection is kept,
  instead of being saved as protection off or as no token required.
