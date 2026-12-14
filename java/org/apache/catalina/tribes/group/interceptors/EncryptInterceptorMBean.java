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
package org.apache.catalina.tribes.group.interceptors;

public interface EncryptInterceptorMBean {

    // Config
    int getOptionFlag();
    void setOptionFlag(int optionFlag);

    void setEncryptionAlgorithm(String algorithm);
    String getEncryptionAlgorithm();
    void setEncryptionKey(byte[] key);
    byte[] getEncryptionKey();
    void setProviderName(String provider);
    String getProviderName();

    /**
     * Sets the time-based replay window in milliseconds.
     *
     * @param replayWindowTime the replay window time
     */
    void setReplayWindowTime(long replayWindowTime);

    /**
     * Returns the time-based replay window in milliseconds.
     *
     * @return the replay window time
     */
    long getReplayWindowTime();

    /**
     * Sets the maximum number of replay cache entries.
     *
     * @param replayWindowMessageCount the replay window message count
     */
    void setReplayWindowMessageCount(int replayWindowMessageCount);

    /**
     * Returns the maximum number of replay cache entries.
     *
     * @return the replay window message count
     */
    int getReplayWindowMessageCount();
}
