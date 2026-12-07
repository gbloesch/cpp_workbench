#include <string>

struct MYSQL {};
int mysql_query(MYSQL*, const char*);

void sqlExamples(MYSQL* db, const std::string& username) {

    // 1. Direct SQL Injection
    std::string query1 =
        "SELECT * FROM users WHERE name='" + username + "'";

    mysql_query(db, query1.c_str());


    // 2. SQL Injection Through a Variable
    std::string userInput = username;
    std::string query2 =
        "DELETE FROM users WHERE name='" + userInput + "'";

    mysql_query(db, query2.c_str());


    // 3. SQL Injection Using +=
    std::string query3 = "SELECT * FROM users WHERE name='";
    query3 += username;
    query3 += "'";

    mysql_query(db, query3.c_str());


    // 4. SQL Injection Inside an IF Statement
    if (!username.empty()) {
        std::string query4 =
            "UPDATE users SET active=1 WHERE name='" + username + "'";

        mysql_query(db, query4.c_str());
    }


    // 5. Safe SQL Query
    std::string safeQuery =
        "SELECT * FROM users WHERE active=1";

    mysql_query(db, safeQuery.c_str());


    // Live Demo: Unsafe Code
    std::string query =
    "SELECT * FROM users WHERE name='" + username + "'";
    //"SELECT * FROM users WHERE active=1";
    mysql_query(db, query.c_str());
    
}
