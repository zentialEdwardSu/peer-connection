import com.betterhv.transport.core.TransportConfig;
import com.betterhv.transport.core.TransportErrorCode;
import com.betterhv.transport.core.wire.*;

final class LegacyJava implements WireCodec<BinaryFrame> {
  private final WireCodec<BinaryFrame> delegate = DefaultBinaryWireCodec.INSTANCE;

  static WireCodec<BinaryFrame> verify() {
    var config = new TransportConfig((byte) 78, (byte) 76, 4, "example/v4",
        new byte[] {78, 76, 67, 52}, new byte[] {78, 76, 68, 52}, 39818, 39817,
        "DIRECT-BH-", "example/v4/p2p/credentials", 4, 0, 0);
    if (config.component13() != 0 || !config.getKdfDomain().equals("example/v4")) {
      throw new AssertionError("TransportConfig Java constructor/component linkage");
    }
    return new LegacyJava();
  }

  public byte[] encodeFrame(BinaryFrame frame) { return delegate.encodeFrame(frame); }
  public BinaryFrame decodeFrame(byte[] bytes) { return delegate.decodeFrame(bytes); }
  public int tagOf(BinaryFrame frame) { return delegate.tagOf(frame); }
  public BinaryFrame pingFrame(long time) { return delegate.pingFrame(time); }
  public BinaryFrame errorFrame(TransportErrorCode code, String message) { return delegate.errorFrame(code, message); }
  public BinaryFrame resetFrame(TransportErrorCode code, String message, boolean retryable) {
    return delegate.resetFrame(code, message, retryable);
  }
  public boolean isPing(BinaryFrame frame) { return delegate.isPing(frame); }
  public WireError extractError(BinaryFrame frame) { return delegate.extractError(frame); }
  public WireError extractReset(BinaryFrame frame) { return delegate.extractReset(frame); }
  public byte[] encodeClientHello(HelloData.Client value) { return delegate.encodeClientHello(value); }
  public HelloData.Client decodeClientHello(byte[] bytes) { return delegate.decodeClientHello(bytes); }
  public byte[] encodeServerHello(HelloData.Server value) { return delegate.encodeServerHello(value); }
  public HelloData.Server decodeServerHello(byte[] bytes) { return delegate.decodeServerHello(bytes); }
  public byte[] encodePairing(PairingMessage value) { return delegate.encodePairing(value); }
  public PairingMessage decodePairing(byte[] bytes) { return delegate.decodePairing(bytes); }
  public byte[] pairingTranscript(PairingData value) { return delegate.pairingTranscript(value); }
  public byte[] encodeTicket(SessionTicketData value) { return delegate.encodeTicket(value); }
  public SessionTicketData decodeTicket(byte[] bytes) { return delegate.decodeTicket(bytes); }
  public byte[] encodeDiscovery(DiscoveryData value) { return delegate.encodeDiscovery(value); }
  public DiscoveryData decodeDiscovery(byte[] bytes) { return delegate.decodeDiscovery(bytes); }
}
