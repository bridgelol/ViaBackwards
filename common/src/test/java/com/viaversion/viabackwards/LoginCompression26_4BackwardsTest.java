/*
 * This file is part of ViaBackwards - https://github.com/ViaVersion/ViaBackwards
 * Copyright (C) 2016-2026 ViaVersion and contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
package com.viaversion.viabackwards;

import com.viaversion.viabackwards.protocol.v26_4to26_3.Protocol26_4To26_3;
import com.viaversion.viaversion.api.Via;
import com.viaversion.viaversion.api.protocol.packet.State;
import com.viaversion.viaversion.api.protocol.version.ProtocolVersion;
import com.viaversion.viaversion.api.type.Types;
import com.viaversion.viaversion.connection.UserConnectionImpl;
import com.viaversion.viaversion.exception.CancelCodecException;
import com.viaversion.viaversion.platform.ViaDecodeHandler;
import com.viaversion.viaversion.platform.ViaEncodeHandler;
import com.viaversion.viaversion.protocol.ProtocolPipelineImpl;
import com.viaversion.viaversion.protocols.base.ClientboundLoginPackets;
import com.viaversion.viaversion.protocols.base.ServerboundLoginPackets;
import com.viaversion.viaversion.protocols.v1_21_7to1_21_9.packet.ServerboundConfigurationPackets1_21_9;
import com.viaversion.viaversion.protocols.v26_3to26_4.provider.LoginCompressionProvider;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandler;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelPipeline;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.ByteToMessageDecoder;
import io.netty.handler.codec.MessageToByteEncoder;
import io.netty.handler.codec.MessageToMessageDecoder;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.zip.Deflater;
import java.util.zip.Inflater;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

final class LoginCompression26_4BackwardsTest {

    private static final String TAIL_ANCHOR = "tail-anchor";
    private static final String SPLITTER = "splitter";
    private static final String DECOMPRESS = "decompress";
    private static final String PREPENDER = "prepender";
    private static final String COMPRESS = "compress";

    @BeforeAll
    static void initPlatform() throws InterruptedException, IOException {
        PlatformTestBase.ensureLoaded();
    }

    private static Protocol26_4To26_3 protocol() {
        return Via.getManager().getProtocolManager().getProtocol(Protocol26_4To26_3.class);
    }

    private static EmbeddedChannel newChannel() {
        final EmbeddedChannel channel = new EmbeddedChannel(new ChannelInboundHandlerAdapter());
        channel.pipeline().addFirst(TAIL_ANCHOR, new ChannelInboundHandlerAdapter());
        return channel;
    }

    private static void addHandler(final ChannelPipeline pipeline, final String name, final ChannelHandler handler) {
        pipeline.addBefore(TAIL_ANCHOR, name, handler);
    }

    @Test
    void compressed256LoginToConfiguration() {
        runCompressed26_4ServerTo26_3Client(256, true);
        runCompressed26_4ServerTo26_3Client(256, false);
    }

    @Test
    void compressedZeroThresholdLoginToConfiguration() {
        runCompressed26_4ServerTo26_3Client(0, false);
    }

    @Test
    void uncompressedLoginToConfiguration() {
        final List<ByteBuf> serverReceived = new ArrayList<>();
        final EmbeddedChannel channel = newChannel();
        final UserConnectionImpl user = createServerConnection(channel);
        final ChannelPipeline pipeline = channel.pipeline();

        addHandler(pipeline, SPLITTER, new VarIntFrameDecoder());
        addHandler(pipeline, ViaDecodeHandler.NAME, new ViaDecodeHandler(user));
        addHandler(pipeline, "decoder", new ChannelInboundHandlerAdapter() {
            @Override
            public void channelRead(final ChannelHandlerContext ctx, final Object msg) {
                final ByteBuf buf = (ByteBuf) msg;
                serverReceived.add(buf.copy());
                buf.release();
            }
        });
        addHandler(pipeline, PREPENDER, new VarIntFrameEncoder());
        addHandler(pipeline, ViaEncodeHandler.NAME, new ViaEncodeHandler(user));

        final UUID uuid = UUID.randomUUID();
        final UUID sessionId = UUID.randomUUID();
        channel.writeOutbound(createLoginFinished26_4(uuid, "Uncompressed", sessionId, false, (byte) 0x00));

        Assertions.assertNull(pipeline.get(LoginCompressionProvider.EARLY_COMPRESSOR_NAME));
        Assertions.assertNull(pipeline.get(LoginCompressionProvider.EARLY_DECOMPRESSOR_NAME));

        final ByteBuf out = unframe(readOutbound(channel));
        Assertions.assertEquals(ClientboundLoginPackets.LOGIN_FINISHED.getId(), Types.VAR_INT.readPrimitive(out));
        Assertions.assertEquals(uuid, Types.UUID.read(out));
        Assertions.assertEquals("Uncompressed", Types.STRING.read(out));
        Assertions.assertEquals(0, Types.VAR_INT.readPrimitive(out));
        Assertions.assertEquals(sessionId, Types.UUID.read(out));
        Assertions.assertFalse(out.isReadable());
        out.release();

        // Uncompressed login_acknowledged + brand
        final ByteBuf coalesced = Unpooled.buffer();
        writeFramed(coalesced, createLoginAcknowledged());
        writeFramed(coalesced, createBrand("vanilla-26.3"));
        channel.writeInbound(coalesced);
        channel.checkException();

        Assertions.assertEquals(2, serverReceived.size());
        Assertions.assertEquals(ServerboundLoginPackets.LOGIN_ACKNOWLEDGED.getId(), Types.VAR_INT.readPrimitive(serverReceived.get(0)));
        Assertions.assertEquals(ServerboundConfigurationPackets1_21_9.CUSTOM_PAYLOAD.getId(), Types.VAR_INT.readPrimitive(serverReceived.get(1)));
        serverReceived.forEach(ByteBuf::release);
        finishAndRelease(channel);
    }

    @Test
    void separateApplyOptionsDisablesEarlyCompressionAndRepliesOptionsApplied() {
        final List<ByteBuf> serverReceived = new ArrayList<>();
        final EmbeddedChannel channel = newChannel();
        final UserConnectionImpl user = createServerConnection(channel);
        final ChannelPipeline pipeline = channel.pipeline();

        addHandler(pipeline, SPLITTER, new VarIntFrameDecoder());
        addHandler(pipeline, ViaDecodeHandler.NAME, new ViaDecodeHandler(user));
        addHandler(pipeline, "decoder", new ChannelInboundHandlerAdapter() {
            @Override
            public void channelRead(final ChannelHandlerContext ctx, final Object msg) {
                final ByteBuf buf = (ByteBuf) msg;
                serverReceived.add(buf.copy());
                final int packetId = Types.VAR_INT.readPrimitive(buf);
                if (packetId == ServerboundLoginPackets.OPTIONS_APPLIED.getId()) {
                    // Server installs real compression upon receiving OPTIONS_APPLIED
                    ctx.pipeline().addAfter(SPLITTER, DECOMPRESS, new TestCompressionDecoder(256));
                    ctx.pipeline().addAfter(PREPENDER, COMPRESS, new TestCompressionEncoder(256));
                }
                buf.release();
            }
        });
        addHandler(pipeline, PREPENDER, new VarIntFrameEncoder());
        addHandler(pipeline, ViaEncodeHandler.NAME, new ViaEncodeHandler(user));

        // 1. Server sends setup_compression(256)
        channel.writeOutbound(createSetupCompression(256));
        Assertions.assertNotNull(pipeline.get(LoginCompressionProvider.EARLY_COMPRESSOR_NAME));
        Assertions.assertNotNull(pipeline.get(LoginCompressionProvider.EARLY_DECOMPRESSOR_NAME));

        // 2. Server sends separate apply_options(0x02) -> cancelled to 26.3 client, replies 0x05 options_applied to server, disables early handlers
        final ByteBuf applyOptions = Unpooled.buffer();
        Types.VAR_INT.writePrimitive(applyOptions, ClientboundLoginPackets.APPLY_OPTIONS.getId());
        applyOptions.writeByte(0x02);
        try {
            channel.writeOutbound(applyOptions);
            Assertions.fail("Expected APPLY_OPTIONS to be cancelled");
        } catch (final Exception e) {
            Assertions.assertTrue(e instanceof CancelCodecException || e.getCause() instanceof CancelCodecException,
                "Unexpected exception: " + e);
        }
        channel.runPendingTasks();

        Assertions.assertNull(pipeline.get(LoginCompressionProvider.EARLY_COMPRESSOR_NAME));
        Assertions.assertNull(pipeline.get(LoginCompressionProvider.EARLY_DECOMPRESSOR_NAME));
        Assertions.assertNotNull(pipeline.get(COMPRESS));
        Assertions.assertNotNull(pipeline.get(DECOMPRESS));
        Assertions.assertEquals(1, serverReceived.size());
        Assertions.assertEquals(ServerboundLoginPackets.OPTIONS_APPLIED.getId(), Types.VAR_INT.readPrimitive(serverReceived.get(0)));

        // Outbound should only contain setup_compression (apply_options was cancelled)
        final ByteBuf p0 = unframe(readOutbound(channel));
        Assertions.assertEquals(ClientboundLoginPackets.LOGIN_COMPRESSION.getId(), Types.VAR_INT.readPrimitive(p0));
        Assertions.assertEquals(256, Types.VAR_INT.readPrimitive(p0));
        p0.release();
        Assertions.assertNull(channel.readOutbound());

        serverReceived.forEach(ByteBuf::release);
        finishAndRelease(channel);
    }

    private static void runCompressed26_4ServerTo26_3Client(final int threshold, final boolean largeProfile) {
        final List<ByteBuf> serverReceived = new ArrayList<>();
        final EmbeddedChannel channel = newChannel();
        final UserConnectionImpl user = createServerConnection(channel);
        final ChannelPipeline pipeline = channel.pipeline();

        addHandler(pipeline, SPLITTER, new VarIntFrameDecoder());
        addHandler(pipeline, ViaDecodeHandler.NAME, new ViaDecodeHandler(user));
        addHandler(pipeline, "decoder", new ChannelInboundHandlerAdapter() {
            @Override
            public void channelRead(final ChannelHandlerContext ctx, final Object msg) {
                final ByteBuf buf = (ByteBuf) msg;
                serverReceived.add(buf.copy());
                final int packetId = Types.VAR_INT.readPrimitive(buf);
                if (serverReceived.size() == 1 && packetId == ServerboundLoginPackets.LOGIN_ACKNOWLEDGED.getId() && !buf.isReadable()) {
                    // Simulate 26.4 server's handleLoginAcknowledgement installing real decompress + compress
                    user.getProtocolInfo().setState(State.CONFIGURATION);
                    ctx.pipeline().addAfter(SPLITTER, DECOMPRESS, new TestCompressionDecoder(threshold));
                    ctx.pipeline().addAfter(PREPENDER, COMPRESS, new TestCompressionEncoder(threshold));
                }
                buf.release();
            }
        });
        addHandler(pipeline, PREPENDER, new VarIntFrameEncoder());
        addHandler(pipeline, ViaEncodeHandler.NAME, new ViaEncodeHandler(user));

        // 1. 26.4 server sends 0x03 setup_compression(threshold) uncompressed
        channel.writeOutbound(createSetupCompression(threshold));
        Assertions.assertNotNull(pipeline.get(LoginCompressionProvider.EARLY_COMPRESSOR_NAME));
        Assertions.assertNotNull(pipeline.get(LoginCompressionProvider.EARLY_DECOMPRESSOR_NAME));

        // 2. 26.4 server sends 0x02 login_finished(..., options=0x02) uncompressed; ViaBackwards strips options & early compressor compresses it!
        final UUID uuid = UUID.randomUUID();
        final UUID sessionId = UUID.randomUUID();
        channel.writeOutbound(createLoginFinished26_4(uuid, "Player26_3", sessionId, largeProfile, (byte) 0x02));

        // Packet 0 (0x03) MUST arrive UNCOMPRESSED on the wire for 26.3 client
        final ByteBuf p0 = unframe(readOutbound(channel));
        Assertions.assertEquals(ClientboundLoginPackets.LOGIN_COMPRESSION.getId(), Types.VAR_INT.readPrimitive(p0));
        Assertions.assertEquals(threshold, Types.VAR_INT.readPrimitive(p0));
        Assertions.assertFalse(p0.isReadable());
        p0.release();

        // Packet 1 (0x02) MUST arrive COMPRESSED on the wire for 26.3 client, with byte options stripped!
        final ByteBuf p1 = decompressFrame(readOutbound(channel), threshold);
        Assertions.assertEquals(ClientboundLoginPackets.LOGIN_FINISHED.getId(), Types.VAR_INT.readPrimitive(p1));
        Assertions.assertEquals(uuid, Types.UUID.read(p1));
        Assertions.assertEquals("Player26_3", Types.STRING.read(p1));
        final int props = Types.VAR_INT.readPrimitive(p1);
        for (int i = 0; i < props; i++) {
            Types.STRING.read(p1);
            Types.STRING.read(p1);
            if (p1.readBoolean()) {
                Types.STRING.read(p1);
            }
        }
        Assertions.assertEquals(sessionId, Types.UUID.read(p1));
        Assertions.assertFalse(p1.isReadable());
        p1.release();

        // 3. 26.3 client sends COALESCED [compressed 0x03 login_acknowledged] + [compressed brand] in a single TCP read!
        final ByteBuf coalesced = Unpooled.buffer();
        writeCompressedFramed(coalesced, createLoginAcknowledged(), threshold);
        final String brand = "vanilla-26.3-" + "x".repeat(300);
        writeCompressedFramed(coalesced, createBrand(brand), threshold);

        channel.writeInbound(coalesced);
        channel.checkException();

        Assertions.assertEquals(2, serverReceived.size());
        Assertions.assertEquals(ServerboundLoginPackets.LOGIN_ACKNOWLEDGED.getId(), Types.VAR_INT.readPrimitive(serverReceived.get(0)));
        Assertions.assertEquals(ServerboundConfigurationPackets1_21_9.CUSTOM_PAYLOAD.getId(), Types.VAR_INT.readPrimitive(serverReceived.get(1)));
        Assertions.assertEquals("minecraft:brand", Types.STRING.read(serverReceived.get(1)));
        Assertions.assertEquals(brand, Types.STRING.read(serverReceived.get(1)));
        Assertions.assertNull(pipeline.get(LoginCompressionProvider.EARLY_COMPRESSOR_NAME));
        Assertions.assertNull(pipeline.get(LoginCompressionProvider.EARLY_DECOMPRESSOR_NAME));
        Assertions.assertNotNull(pipeline.get(COMPRESS));
        Assertions.assertNotNull(pipeline.get(DECOMPRESS));

        serverReceived.forEach(ByteBuf::release);
        finishAndRelease(channel);
    }

    private static UserConnectionImpl createServerConnection(final EmbeddedChannel channel) {
        final UserConnectionImpl user = new UserConnectionImpl(channel, false);
        user.getProtocolInfo().setProtocolVersion(ProtocolVersion.v26_3);
        user.getProtocolInfo().setServerProtocolVersion(ProtocolVersion.v26_4);
        user.getProtocolInfo().setState(State.LOGIN);
        final ProtocolPipelineImpl pipeline = new ProtocolPipelineImpl(user);
        pipeline.add(protocol());
        return user;
    }

    private static ByteBuf createSetupCompression(final int threshold) {
        final ByteBuf buf = Unpooled.buffer();
        Types.VAR_INT.writePrimitive(buf, ClientboundLoginPackets.LOGIN_COMPRESSION.getId());
        Types.VAR_INT.writePrimitive(buf, threshold);
        return buf;
    }

    private static ByteBuf createLoginFinished26_4(
        final UUID uuid,
        final String name,
        final UUID sessionId,
        final boolean largeProfile,
        final byte options
    ) {
        final ByteBuf buf = Unpooled.buffer();
        Types.VAR_INT.writePrimitive(buf, ClientboundLoginPackets.LOGIN_FINISHED.getId());
        Types.UUID.write(buf, uuid);
        Types.STRING.write(buf, name);
        if (largeProfile) {
            Types.VAR_INT.writePrimitive(buf, 1);
            Types.STRING.write(buf, "textures");
            Types.STRING.write(buf, "A".repeat(400));
            buf.writeBoolean(false);
        } else {
            Types.VAR_INT.writePrimitive(buf, 0);
        }
        Types.UUID.write(buf, sessionId);
        buf.writeByte(options);
        return buf;
    }

    private static ByteBuf createLoginAcknowledged() {
        final ByteBuf buf = Unpooled.buffer();
        Types.VAR_INT.writePrimitive(buf, ServerboundLoginPackets.LOGIN_ACKNOWLEDGED.getId());
        return buf;
    }

    private static ByteBuf createBrand(final String brand) {
        final ByteBuf buf = Unpooled.buffer();
        Types.VAR_INT.writePrimitive(buf, ServerboundConfigurationPackets1_21_9.CUSTOM_PAYLOAD.getId());
        Types.STRING.write(buf, "minecraft:brand");
        Types.STRING.write(buf, brand);
        return buf;
    }

    private static ByteBuf readOutbound(final EmbeddedChannel channel) {
        final ByteBuf buf = (ByteBuf) channel.readOutbound();
        Assertions.assertNotNull(buf, "Expected outbound ByteBuf");
        return buf;
    }

    private static void finishAndRelease(final EmbeddedChannel channel) {
        channel.finish();
        Object msg;
        while ((msg = channel.readOutbound()) != null) {
            if (msg instanceof final ByteBuf buf) {
                buf.release();
            }
        }
        while ((msg = channel.readInbound()) != null) {
            if (msg instanceof final ByteBuf buf) {
                buf.release();
            }
        }
    }

    private static ByteBuf unframe(final ByteBuf framed) {
        try {
            final int length = Types.VAR_INT.readPrimitive(framed);
            Assertions.assertEquals(length, framed.readableBytes());
            return framed.readSlice(length).retain();
        } finally {
            framed.release();
        }
    }

    private static void writeFramed(final ByteBuf target, final ByteBuf payload) {
        try {
            Types.VAR_INT.writePrimitive(target, payload.readableBytes());
            target.writeBytes(payload);
        } finally {
            payload.release();
        }
    }

    private static void writeCompressedFramed(final ByteBuf target, final ByteBuf payload, final int threshold) {
        final ByteBuf compressed = Unpooled.buffer();
        try {
            final int rawLen = payload.readableBytes();
            if (rawLen < threshold) {
                Types.VAR_INT.writePrimitive(compressed, 0);
                compressed.writeBytes(payload);
            } else {
                Types.VAR_INT.writePrimitive(compressed, rawLen);
                final byte[] raw = new byte[rawLen];
                payload.readBytes(raw);
                final Deflater deflater = new Deflater();
                try {
                    deflater.setInput(raw);
                    deflater.finish();
                    final byte[] chunk = new byte[1024];
                    while (!deflater.finished()) {
                        final int n = deflater.deflate(chunk);
                        compressed.writeBytes(chunk, 0, n);
                    }
                } finally {
                    deflater.end();
                }
            }
            Types.VAR_INT.writePrimitive(target, compressed.readableBytes());
            target.writeBytes(compressed);
        } finally {
            compressed.release();
            payload.release();
        }
    }

    private static ByteBuf decompressFrame(final ByteBuf framed, final int threshold) {
        final ByteBuf body = unframe(framed);
        try {
            final int uncompressedLen = Types.VAR_INT.readPrimitive(body);
            if (uncompressedLen == 0) {
                Assertions.assertTrue(body.readableBytes() < threshold, "Expected packet >= threshold to be deflated");
                return body.readSlice(body.readableBytes()).retain();
            }
            Assertions.assertTrue(uncompressedLen >= threshold);
            final byte[] deflated = new byte[body.readableBytes()];
            body.readBytes(deflated);
            final byte[] inflated = new byte[uncompressedLen];
            final Inflater inflater = new Inflater();
            try {
                inflater.setInput(deflated);
                final int total = inflater.inflate(inflated);
                Assertions.assertEquals(uncompressedLen, total);
                return Unpooled.wrappedBuffer(inflated);
            } catch (final Exception e) {
                throw new AssertionError("Failed to inflate frame", e);
            } finally {
                inflater.end();
            }
        } finally {
            body.release();
        }
    }

    private static final class VarIntFrameDecoder extends ByteToMessageDecoder {

        @Override
        protected void decode(final ChannelHandlerContext ctx, final ByteBuf in, final List<Object> out) {
            in.markReaderIndex();
            if (!in.isReadable()) {
                return;
            }
            final int length = Types.VAR_INT.readPrimitive(in);
            if (in.readableBytes() < length) {
                in.resetReaderIndex();
                return;
            }
            out.add(in.readSlice(length).retain());
        }
    }

    private static final class VarIntFrameEncoder extends MessageToByteEncoder<ByteBuf> {

        @Override
        protected void encode(final ChannelHandlerContext ctx, final ByteBuf msg, final ByteBuf out) {
            Types.VAR_INT.writePrimitive(out, msg.readableBytes());
            out.writeBytes(msg);
        }
    }

    private static final class TestCompressionEncoder extends MessageToByteEncoder<ByteBuf> {

        private final int threshold;

        private TestCompressionEncoder(final int threshold) {
            this.threshold = threshold;
        }

        @Override
        protected void encode(final ChannelHandlerContext ctx, final ByteBuf msg, final ByteBuf out) {
            final int len = msg.readableBytes();
            if (len < threshold) {
                Types.VAR_INT.writePrimitive(out, 0);
                out.writeBytes(msg);
                return;
            }
            Types.VAR_INT.writePrimitive(out, len);
            final byte[] raw = new byte[len];
            msg.readBytes(raw);
            final Deflater deflater = new Deflater();
            try {
                deflater.setInput(raw);
                deflater.finish();
                final byte[] chunk = new byte[1024];
                while (!deflater.finished()) {
                    final int n = deflater.deflate(chunk);
                    out.writeBytes(chunk, 0, n);
                }
            } finally {
                deflater.end();
            }
        }
    }

    private static final class TestCompressionDecoder extends MessageToMessageDecoder<ByteBuf> {

        private final int threshold;

        private TestCompressionDecoder(final int threshold) {
            this.threshold = threshold;
        }

        @Override
        protected void decode(final ChannelHandlerContext ctx, final ByteBuf in, final List<Object> out) throws Exception {
            final int outLen = Types.VAR_INT.readPrimitive(in);
            if (outLen == 0) {
                out.add(in.readBytes(in.readableBytes()));
                return;
            }
            Assertions.assertTrue(outLen >= threshold);
            final byte[] deflated = new byte[in.readableBytes()];
            in.readBytes(deflated);
            final byte[] inflated = new byte[outLen];
            final Inflater inflater = new Inflater();
            try {
                inflater.setInput(deflated);
                final int total = inflater.inflate(inflated);
                Assertions.assertEquals(outLen, total);
                out.add(Unpooled.wrappedBuffer(inflated));
            } finally {
                inflater.end();
            }
        }
    }
}
