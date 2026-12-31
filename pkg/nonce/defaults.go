package nonce

import "time"

var opTimeout = 10 * time.Second

const maxOptimisticRetries = 4
