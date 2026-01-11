package org.example.server;

public enum RequestStatus {
    PRE_PREPARED("PP"),
    PREPARED("P"),
    COMMITTED("C"),
    EXECUTED("E");

    private final String code;

    RequestStatus(String code) {
        this.code = code;
    }

    public String getCode() {
        return code;
    }
}
