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
package org.apache.catalina.servlets;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.authenticator.BasicAuthenticator;
import org.apache.catalina.realm.NullRealm;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.compat.JrePlatform;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.apache.tomcat.util.descriptor.web.SecurityCollection;
import org.apache.tomcat.util.descriptor.web.SecurityConstraint;

/**
 * Tests that the CGI servlet locates scripts via the web application's
 * resources so that security constraints configured for the path info of
 * the CGI servlet mapping cannot be bypassed by requesting an alias of the
 * script (e.g. a different case on a case insensitive file system or a
 * symbolic link).
 *
 * @see <a href="https://www.cve.org/CVERecord?id=CVE-2025-46701">CVE-2025-46701</a>
 */
public class TestCGIServletScriptLookup extends TomcatBaseTest {

    private static final String CGI_PATH_PREFIX = "WEB-INF/cgi";


    @Test
    public void testPublicScript() throws Exception {
        startDirectoryContext();

        ByteChunk out = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/public.sh", out, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertTrue(out.toString(), out.toString().contains("OUTPUT=PUBLIC"));
    }


    @Test
    public void testPublicScriptWithPathInfo() throws Exception {
        startDirectoryContext();

        ByteChunk out = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/public.sh/extra/info", out, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        String body = out.toString();
        Assert.assertTrue(body, body.contains("OUTPUT=PUBLIC"));
        Assert.assertTrue(body, body.contains("PATH_INFO=[/extra/info]"));
    }


    @Test
    public void testScriptInSubDirectory() throws Exception {
        startDirectoryContext();

        ByteChunk out = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/tools/run.sh", out, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertTrue(out.toString(), out.toString().contains("OUTPUT=TOOLS"));
    }


    @Test
    public void testMissingScript() throws Exception {
        startDirectoryContext();

        ByteChunk out = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/missing.sh", out, null);

        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
    }


    @Test
    public void testProtectedScript() throws Exception {
        startDirectoryContext();

        ByteChunk out = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/secret.sh", out, null);

        Assert.assertEquals(HttpServletResponse.SC_FORBIDDEN, rc);
        assertNotExecuted(out, "SECRET");
    }


    @Test
    public void testProtectedScriptInDirectory() throws Exception {
        startDirectoryContext();

        ByteChunk out = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/admin/run.sh", out, null);

        Assert.assertEquals(HttpServletResponse.SC_FORBIDDEN, rc);
        assertNotExecuted(out, "ADMIN");
    }


    /*
     * On a case insensitive file system the java.io.File based lookup found
     * the script and the security constraint (which is case sensitive) did not
     * apply.
     */
    @Test
    public void testProtectedScriptCaseVariant() throws Exception {
        startDirectoryContext();

        ByteChunk out = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/SECRET.sh", out, null);

        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        assertNotExecuted(out, "SECRET");
    }


    @Test
    public void testProtectedScriptInDirectoryCaseVariant() throws Exception {
        startDirectoryContext();

        ByteChunk out = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/ADMIN/run.sh", out, null);

        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        assertNotExecuted(out, "ADMIN");
    }


    /*
     * A symbolic link is an alias of the script that the file system resolves
     * in the same way as a case insensitive file system resolves a different
     * case. It must not be possible to reach the protected script via such an
     * alias.
     */
    @Test
    public void testProtectedScriptSymlinkAlias() throws Exception {
        File docBase = createDocBase();
        File cgiDir = new File(docBase, CGI_PATH_PREFIX);
        createSymbolicLink(new File(cgiDir, "alias.sh"), new File(cgiDir, "secret.sh"));
        startContext(docBase);

        ByteChunk out = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/alias.sh", out, null);

        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        assertNotExecuted(out, "SECRET");
    }


    @Test
    public void testProtectedScriptInDirectorySymlinkAlias() throws Exception {
        File docBase = createDocBase();
        File cgiDir = new File(docBase, CGI_PATH_PREFIX);
        createSymbolicLink(new File(cgiDir, "alias"), new File(cgiDir, "admin"));
        startContext(docBase);

        ByteChunk out = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/alias/run.sh", out, null);

        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        assertNotExecuted(out, "ADMIN");
    }


    @Test
    public void testScriptInWar() throws Exception {
        startWarContext();

        ByteChunk out = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/public.sh/extra", out, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        String body = out.toString();
        Assert.assertTrue(body, body.contains("OUTPUT=PUBLIC"));
        Assert.assertTrue(body, body.contains("PATH_INFO=[/extra]"));

        // Second request uses the previously extracted script
        out.recycle();
        rc = getUrl("http://localhost:" + getPort() + "/cgi/public.sh", out, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertTrue(out.toString(), out.toString().contains("OUTPUT=PUBLIC"));
    }


    @Test
    public void testProtectedScriptInWarCaseVariant() throws Exception {
        startWarContext();

        ByteChunk out = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/secret.sh", out, null);
        Assert.assertEquals(HttpServletResponse.SC_FORBIDDEN, rc);
        assertNotExecuted(out, "SECRET");

        out.recycle();
        rc = getUrl("http://localhost:" + getPort() + "/cgi/SECRET.sh", out, null);
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        assertNotExecuted(out, "SECRET");
    }


    private void startDirectoryContext() throws Exception {
        startContext(createDocBase());
    }


    private File createDocBase() throws IOException {
        assumeShellAvailable();

        File docBase = new File(getTemporaryDirectory(), "cgi-" + testName.getMethodName());
        addDeleteOnTearDown(docBase);
        File cgiDir = new File(docBase, CGI_PATH_PREFIX);
        File adminDir = new File(cgiDir, "admin");
        File toolsDir = new File(cgiDir, "tools");
        Assert.assertTrue(adminDir.mkdirs());
        Assert.assertTrue(toolsDir.mkdirs());

        writeFile(new File(cgiDir, "public.sh"), script("PUBLIC"));
        writeFile(new File(cgiDir, "secret.sh"), script("SECRET"));
        writeFile(new File(adminDir, "run.sh"), script("ADMIN"));
        writeFile(new File(toolsDir, "run.sh"), script("TOOLS"));

        return docBase;
    }


    private void startWarContext() throws Exception {
        assumeShellAvailable();

        File war = new File(getTemporaryDirectory(), "cgi-" + testName.getMethodName() + ".war");
        addDeleteOnTearDown(war);
        try (OutputStream os = new FileOutputStream(war);
                ZipOutputStream zos = new ZipOutputStream(os)) {
            zos.putNextEntry(new ZipEntry("WEB-INF/"));
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry(CGI_PATH_PREFIX + "/"));
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry(CGI_PATH_PREFIX + "/public.sh"));
            zos.write(script("PUBLIC"));
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry(CGI_PATH_PREFIX + "/secret.sh"));
            zos.write(script("SECRET"));
            zos.closeEntry();
        }

        startContext(war);
    }


    private void startContext(File docBase) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        Context ctx = tomcat.addContext("", docBase.getAbsolutePath());

        Wrapper wrapper = Tomcat.addServlet(ctx, "cgi", new CGIServlet());
        wrapper.addInitParameter("cgiPathPrefix", CGI_PATH_PREFIX);
        wrapper.addInitParameter("executable", "/bin/sh");
        ctx.addServletMappingDecoded("/cgi/*", "cgi");

        // Deny all access to the protected scripts
        SecurityCollection collection = new SecurityCollection();
        collection.addPatternDecoded("/cgi/secret.sh");
        collection.addPatternDecoded("/cgi/admin/*");
        SecurityConstraint constraint = new SecurityConstraint();
        constraint.setAuthConstraint(true);
        constraint.addCollection(collection);
        ctx.addConstraint(constraint);

        LoginConfig loginConfig = new LoginConfig();
        loginConfig.setAuthMethod("BASIC");
        ctx.setLoginConfig(loginConfig);
        ctx.getPipeline().addValve(new BasicAuthenticator());
        ctx.setRealm(new NullRealm());

        tomcat.start();
    }


    private static void assumeShellAvailable() {
        Assume.assumeFalse("Test scripts require a POSIX shell", JrePlatform.IS_WINDOWS);
        Assume.assumeTrue("Test scripts require /bin/sh", new File("/bin/sh").isFile());
    }


    private static void createSymbolicLink(File link, File target) {
        try {
            Files.createSymbolicLink(link.toPath(), target.toPath());
        } catch (IOException | UnsupportedOperationException e) {
            Assume.assumeNoException("Unable to create symbolic link", e);
        }
    }


    private static void assertNotExecuted(ByteChunk out, String marker) {
        Assert.assertFalse(out.toString(), out.toString().contains("OUTPUT=" + marker));
    }


    private static byte[] script(String marker) {
        String script = "echo 'Content-Type: text/plain'\n" +
                "echo ''\n" +
                "echo 'OUTPUT=" + marker + "'\n" +
                "echo \"PATH_INFO=[$PATH_INFO]\"\n";
        return script.getBytes(StandardCharsets.ISO_8859_1);
    }


    private static void writeFile(File file, byte[] content) throws IOException {
        try (OutputStream os = new FileOutputStream(file)) {
            os.write(content);
        }
    }
}
