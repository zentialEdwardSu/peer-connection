package com.betterhv.transport.core

class TransferChannelException(val failure: TransferFailure, cause: Throwable? = null) :
  IllegalStateException(failure.message, cause)
