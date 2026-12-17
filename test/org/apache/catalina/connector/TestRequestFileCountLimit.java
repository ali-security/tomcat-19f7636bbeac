/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.connector;

import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.servlet.MultipartConfigElement;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.http.fileupload.impl.FileCountLimitExceededException;

/**
 * End to end tests for CVE-2023-24998. Uploaded files (parts with a file name)
 * are not request parameters so, without a limit on the number of parts, a
 * single multipart request could make the server create and store an
 * unbounded number of uploaded files. The number of parts is now limited by
 * the connector's maxParameterCount, less any parameters already parsed.
 */
public class TestRequestFileCountLimit extends TomcatBaseTest {

    private static final String CRLF = "\r\n";

    private static final String BOUNDARY = "TomcatFileCountBoundary";


    @Test
    public void testFileCountLimitExceeded() throws Exception {
        // Far more uploaded files than maxParameterCount permits
        String response = doMultipartRequest(10, null, buildFileUpload(200));

        Assert.assertTrue(response, response.contains("getParts=" +
                FileCountLimitExceededException.class.getSimpleName() + "-10"));
    }


    @Test
    public void testFileCountAtLimitAllowed() throws Exception {
        String response = doMultipartRequest(10, null, buildFileUpload(10));

        Assert.assertTrue(response, response.contains("getParts=10"));
    }


    @Test
    public void testFileCountLimitIncludesQueryParameters() throws Exception {
        // Three query string parameters leave room for only two parts
        String response = doMultipartRequest(5, "a=1&b=2&c=3", buildFileUpload(3));

        Assert.assertTrue(response, response.contains("getParts=" +
                FileCountLimitExceededException.class.getSimpleName() + "-2"));
    }


    @Test
    public void testFileCountWithQueryParametersAllowed() throws Exception {
        String response = doMultipartRequest(5, "a=1&b=2&c=3", buildFileUpload(2));

        Assert.assertTrue(response, response.contains("getParts=2"));
    }


    @Test
    public void testFileCountNoLimit() throws Exception {
        String response = doMultipartRequest(-1, null, buildFileUpload(200));

        Assert.assertTrue(response, response.contains("getParts=200"));
    }


    private String doMultipartRequest(int maxParameterCount, String queryString, byte[] body)
            throws Exception {

        Tomcat tomcat = getTomcatInstance();

        File uploadDir = new File(getTemporaryDirectory(), "multipart-filecount");
        Assert.assertTrue("Failed to create " + uploadDir,
                uploadDir.mkdirs() || uploadDir.isDirectory());

        Context ctx = tomcat.addContext("", TEMP_DIR);
        Wrapper w = Tomcat.addServlet(ctx, "parts", new PartsServlet());
        // Keep every part in memory - this test is about the number of parts
        w.setMultipartConfigElement(new MultipartConfigElement(
                uploadDir.getCanonicalPath(), -1, -1, 1024 * 1024));
        ctx.addServletMappingDecoded("/parts", "parts");

        tomcat.getConnector().setMaxParameterCount(maxParameterCount);
        tomcat.start();

        Map<String,List<String>> reqHead = new HashMap<>();
        reqHead.put("Content-Type",
                Collections.singletonList("multipart/form-data; boundary=" + BOUNDARY));

        String url = "http://localhost:" + getPort() + "/parts";
        if (queryString != null) {
            url = url + "?" + queryString;
        }

        ByteChunk out = new ByteChunk();
        int rc = postUrl(body, url, out, reqHead, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);

        return out.toString();
    }


    private static byte[] buildFileUpload(int fileCount) {
        StringBuilder body = new StringBuilder();
        for (int i = 0; i < fileCount; i++) {
            body.append("--").append(BOUNDARY).append(CRLF);
            body.append("Content-Disposition: form-data; name=\"file").append(i);
            body.append("\"; filename=\"file").append(i).append(".txt\"").append(CRLF);
            body.append("Content-Type: application/octet-stream").append(CRLF).append(CRLF);
            body.append("content").append(i).append(CRLF);
        }
        body.append("--").append(BOUNDARY).append("--").append(CRLF);
        return body.toString().getBytes(StandardCharsets.ISO_8859_1);
    }


    private static class PartsServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doPost(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {

            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");

            PrintWriter out = resp.getWriter();

            // Trigger the parsing of the query string parameters before the
            // parts so they count against the limit
            req.getParameter("a");

            try {
                out.println("getParts=" + req.getParts().size());
            } catch (IOException ioe) {
                Throwable cause = ioe.getCause();
                if (cause instanceof FileCountLimitExceededException) {
                    out.println("getParts=" + cause.getClass().getSimpleName() + "-" +
                            ((FileCountLimitExceededException) cause).getLimit());
                } else {
                    out.println("getParts=" + ioe);
                }
            } catch (IllegalStateException ise) {
                out.println("getParts=" + ise);
            }
        }
    }
}
