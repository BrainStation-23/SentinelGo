- macOS MDM enrollment: the signed profile's download doesn't follow
  redirects, so its one-time token only goes to the MDM host. When the
  download fails after the server may have used the token, the agent asks for
  a new enrollment profile instead of installing one that no longer works.
