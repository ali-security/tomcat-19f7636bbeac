/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http11;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.CompletionHandler;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.Request;
import org.apache.tomcat.util.http.parser.HttpParser;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SSLSupport;
import org.apache.tomcat.util.net.SendfileDataBase;
import org.apache.tomcat.util.net.SendfileState;
import org.apache.tomcat.util.net.SocketBufferHandler;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * Tests for the handling of I/O errors in {@link Http11InputBuffer} while the
 * request body is being read (CVE-2024-21733).
 * <p>
 * The input buffer's backing array is re-used for every request processed by
 * the same processor. If an I/O error occurs while reading from the socket the
 * buffer has to be returned to a consistent "ready for read" state. If it is
 * not, the region between the end of the current data and the capacity of the
 * buffer - which may contain data from a previous request - is reported as
 * readable and is returned to the application on the next read.
 */
public class TestHttp11InputBufferReadError {

    private static final String REQUEST_HEADERS =
            "POST /test HTTP/1.1\r\n" +
            "Host: localhost\r\n" +
            "Content-Length: 100\r\n" +
            "\r\n";

    private static final byte[] SECRET =
            "SECRET-DATA-FROM-A-PREVIOUS-REQUEST;".getBytes(StandardCharsets.ISO_8859_1);


    @Test
    public void testReadErrorDoesNotExposeStaleData() throws Exception {
        doTestReadError(false);
    }


    @Test
    public void testReadErrorWithPositionResetDoesNotExposeStaleData() throws Exception {
        // Some connectors (e.g. NIO2) may reset the position of the buffer to
        // zero when the read fails.
        // https://bz.apache.org/bugzilla/show_bug.cgi?id=65677
        doTestReadError(true);
    }


    private void doTestReadError(boolean resetPositionOnError) throws Exception {
        Request request = new Request();
        Http11InputBuffer inputBuffer =
                new Http11InputBuffer(request, 8 * 1024, false, new HttpParser(null, null));

        ReadErrorSocketWrapper wrapper = new ReadErrorSocketWrapper(new NioEndpoint(),
                REQUEST_HEADERS.getBytes(StandardCharsets.ISO_8859_1), resetPositionOnError);
        inputBuffer.init(wrapper);

        // The buffer is re-used across requests. Simulate data left behind in
        // the backing array by a previous request.
        byte[] backingArray = inputBuffer.getByteBuffer().array();
        for (int i = 0; i < backingArray.length; i++) {
            backingArray[i] = SECRET[i % SECRET.length];
        }

        Assert.assertTrue(inputBuffer.parseRequestLine(false, 0, 0));
        Assert.assertTrue(inputBuffer.parseHeaders());

        // Read the body. The client has gone away so the read fails.
        TesterBufferHandler handler = new TesterBufferHandler();
        try {
            inputBuffer.doRead(handler);
            Assert.fail("Expected an IOException as the socket read failed");
        } catch (IOException expected) {
            // Expected
        }

        // No data may be reported as available after the failed read.
        Assert.assertEquals(0, inputBuffer.getByteBuffer().remaining());

        // An application (e.g. a non-blocking read that is told data is
        // available) tries to read again. It must not be given data from the
        // input buffer that was never received for this request.
        int read;
        try {
            read = inputBuffer.doRead(handler);
        } catch (IOException expected) {
            // Expected. The failed socket read was repeated.
            read = -1;
        }
        if (read > 0) {
            byte[] leaked = new byte[read];
            handler.getByteBuffer().get(leaked);
            Assert.fail("Read [" + read + "] bytes of data not sent by the client: [" +
                    new String(leaked, StandardCharsets.ISO_8859_1) + "]");
        }
    }


    private static class TesterBufferHandler implements ApplicationBufferHandler {

        private ByteBuffer byteBuffer;

        @Override
        public void setByteBuffer(ByteBuffer buffer) {
            byteBuffer = buffer;
        }

        @Override
        public ByteBuffer getByteBuffer() {
            return byteBuffer;
        }

        @Override
        public void expand(int size) {
            // NO-OP
        }
    }


    /**
     * Minimal {@link SocketWrapperBase} that returns the request headers on the
     * first read and fails every subsequent read as if the client had closed
     * the connection.
     */
    private static class ReadErrorSocketWrapper extends SocketWrapperBase<NioChannel> {

        private final byte[] data;
        private final boolean resetPositionOnError;
        private boolean dataRead = false;

        ReadErrorSocketWrapper(NioEndpoint endpoint, byte[] data, boolean resetPositionOnError) {
            super(null, endpoint);
            socketBufferHandler = new SocketBufferHandler(1024, 1024, false);
            this.data = Arrays.copyOf(data, data.length);
            this.resetPositionOnError = resetPositionOnError;
        }

        @Override
        protected void populateRemoteHost() {
            // NO-OP
        }

        @Override
        protected void populateRemoteAddr() {
            // NO-OP
        }

        @Override
        protected void populateRemotePort() {
            // NO-OP
        }

        @Override
        protected void populateLocalName() {
            // NO-OP
        }

        @Override
        protected void populateLocalAddr() {
            // NO-OP
        }

        @Override
        protected void populateLocalPort() {
            // NO-OP
        }

        @Override
        public int read(boolean block, byte[] b, int off, int len) throws IOException {
            throw new IOException("Connection reset");
        }

        @Override
        public int read(boolean block, ByteBuffer to) throws IOException {
            if (!dataRead) {
                dataRead = true;
                to.put(data);
                return data.length;
            }
            if (resetPositionOnError) {
                to.position(0);
            }
            throw new IOException("Connection reset");
        }

        @Override
        public boolean isReadyForRead() throws IOException {
            return true;
        }

        @Override
        public void setAppReadBufHandler(ApplicationBufferHandler handler) {
            // NO-OP
        }

        @Override
        protected void doClose() {
            // NO-OP
        }

        @Override
        protected void doWrite(boolean block, ByteBuffer from) throws IOException {
            // Discard
            from.position(from.limit());
        }

        @Override
        public void registerReadInterest() {
            // NO-OP
        }

        @Override
        public void registerWriteInterest() {
            // NO-OP
        }

        @Override
        public SendfileDataBase createSendfileData(String filename, long pos, long length) {
            return null;
        }

        @Override
        public SendfileState processSendfile(SendfileDataBase sendfileData) {
            return SendfileState.DONE;
        }

        @Override
        public void doClientAuth(SSLSupport sslSupport) throws IOException {
            // NO-OP
        }

        @Override
        public SSLSupport getSslSupport(String clientCertProvider) {
            return null;
        }

        @Override
        protected <A> OperationState<A> newOperationState(boolean read, ByteBuffer[] buffers,
                int offset, int length, BlockingMode block, long timeout, TimeUnit unit,
                A attachment, CompletionCheck check, CompletionHandler<Long, ? super A> handler,
                Semaphore semaphore, VectoredIOCompletionHandler<A> completion) {
            throw new UnsupportedOperationException();
        }
    }
}
