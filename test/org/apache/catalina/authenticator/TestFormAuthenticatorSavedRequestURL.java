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
package org.apache.catalina.authenticator;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;

import org.apache.catalina.Session;
import org.apache.catalina.session.StandardSession;

/*
 * The URL returned by savedRequestURL() is used as the target of the redirect
 * sent after a successful FORM login. It must never be a protocol relative
 * URL as that would redirect the user to a different host.
 */
@RunWith(Parameterized.class)
public class TestFormAuthenticatorSavedRequestURL {

    @Parameterized.Parameters(name = "{index}: requestURI[{0}], queryString[{1}], expected[{2}]")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();

        parameterSets.add(new Object[] { "/app/page", null, "/app/page" });
        parameterSets.add(new Object[] { "/app/page", "a=b", "/app/page?a=b" });
        parameterSets.add(new Object[] { "/app//page", null, "/app//page" });
        parameterSets.add(new Object[] { "//evil.example.com/", null, "/evil.example.com/" });
        parameterSets.add(new Object[] { "///evil.example.com/", "a=b", "/evil.example.com/?a=b" });
        parameterSets.add(new Object[] { "/\\evil.example.com/", null, "/evil.example.com/" });
        parameterSets.add(new Object[] { "\\/evil.example.com/", null, "/evil.example.com/" });
        parameterSets.add(new Object[] { "\\\\evil.example.com/", null, "/evil.example.com/" });
        parameterSets.add(new Object[] { "//\\//\\evil.example.com/", "a=b", "/evil.example.com/?a=b" });

        return parameterSets;
    }

    @Parameter(0)
    public String requestURI;

    @Parameter(1)
    public String queryString;

    @Parameter(2)
    public String expected;

    @Test
    public void testSavedRequestURL() {
        SavedRequest saved = new SavedRequest();
        saved.setMethod("GET");
        saved.setRequestURI(requestURI);
        saved.setDecodedRequestURI(requestURI);
        saved.setQueryString(queryString);

        Session session = new StandardSession(null);
        session.setNote(Constants.FORM_REQUEST_NOTE, saved);

        Assert.assertEquals(expected, new FormAuthenticator().savedRequestURL(session));
    }
}
