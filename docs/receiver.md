# Receiver

The [receiver](../receiver/README.md) is a small Cloudflare Worker that gives
Google Cloud Tasks a public HTTPS endpoint while its HTTP task delivery is being
recorded. The task URL carries a script of statuses, one per attempt, and the
recorder polls the stored arrivals with a key whose hash is in the URL, then
deletes them once the last delivery has arrived. The README covers the URL
scheme, limits, tests, and deployment.
